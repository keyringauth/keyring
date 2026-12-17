package keyring

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"math"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/str"
)

// The rate limits on signing in, ported from the PHP package's Throttle,
// EnsureNotThrottled and FailureCounts by way of the Rust crate.
//
// A password attempt counts against five limits: its IP address, the
// username as typed (a minute's attempts, and its failures in a row), and
// the account the name found (a minute's attempts, and the failures in a
// row on its password). The address's and the name's limits say so when
// they refuse. The account's refuse quietly: the attempt is answered like a
// wrong password without the password being looked at, so locking an
// account under one name doesn't show which other names are the same
// account's.
//
// The per-minute limits and their locks live in the cache, counted the way
// Laravel's RateLimiter counts: a window that starts at the first attempt.
// Laravel for Go's rate package is a token bucket, which can't lock a key for a
// while or tell a lock from a count, so it isn't used. Failures in a row on
// an account's password live in keyring_failure_counts, where clearing the
// cache can't reach them.
//
// Browsers the account has signed in from (its devices) count apart: per
// address they count for that account alone, they have a minute's attempts
// of their own, and of the failures in a row everyone else may only make
// Limits.ConsecutiveElsewhere, so someone guessing elsewhere can't use the
// whole cap up for the owner.
//
// Nothing here runs inside a database transaction: a database cache joins
// the one open, and a count rolled back with it would be a count lost.

// lockoutsFor is how long a lockout counter lasts after the first lockout.
const lockoutsFor = 24 * time.Hour

// marksLast is how long a mark lasts. The PHP package keeps its marks
// forever. The cache here has no forever, so they last ten years, longer
// than any device lasts unseen.
const marksLast = 10 * 365 * 24 * time.Hour

// limitKind is what a limit counts.
type limitKind int

const (
	// shared is a limit every account shares, like the one per IP address.
	// A success only takes back its own attempt, and its locks stay short.
	shared limitKind = iota
	// perMinute is attempts a minute for an account, or for a name as it
	// was typed.
	perMinute
	// named is failures in a row under a name as it was typed, whoever has
	// it, in the cache: a name nobody has has no row to count them in.
	named
	// consecutive is failures in a row on the account's password, in the
	// database.
	consecutive
)

// limit is one of the limits an attempt runs under.
type limit struct {
	key   string
	max   int64
	decay time.Duration
	kind  limitKind
	// typed is whether a perMinute limit counts a name as it was typed.
	typed bool
	// quiet is whether it refuses without saying so.
	quiet bool
	// unowned is whether it stands in for an account: the name found none.
	unowned bool
	// holdAfter is how many lockouts in a day hold the account as if at
	// the cap, or 0.
	holdAfter int64
	// failures is the failures in a row behind a consecutive limit.
	failures *failureCount
}

func perMinuteLimit(key string, max int, typed bool) limit {
	return limit{key: key, max: int64(max), decay: time.Minute, kind: perMinute, typed: typed}
}

// isAccount reports whether the limit is an account's or a name's, rather
// than the address's.
func (l limit) isAccount() bool {
	return l.kind != shared
}

// throttled is how a throttled attempt ended.
type throttled int

const (
	// verified is an attempt the limits let through, whose proof was right.
	verified throttled = iota
	// failed is an attempt whose proof was wrong, or that a limit refused
	// without saying so. Either way it's answered as wrong credentials.
	failed
	// lockedOut is an attempt a limit refused, and says so.
	lockedOut
)

// outcome is how a throttled attempt ended, with how long until a lock lets
// one through: nil when waiting won't, as the failures in a row reached the
// cap.
type outcome struct {
	result     throttled
	retryAfter *int64
	// announced is whether a lockout was announced already, as a quiet
	// refusal is where the proof would have been checked.
	announced bool
	// accountLocked is whether this failure got the password refused for
	// the account until its limits are cleared.
	accountLocked bool
}

// ipLimits are the limits of a factor that names its own account before
// its proof is checked (a passkey, a link to an identity provider, or a
// primary factor of the application's own not named by the username): the
// address's alone, as the PHP package's Throttle::limitsFor() for an
// attempt that doesn't know its account yet.
func ipLimits(factor, ip string, settings Limits) []limit {
	if settings.PerIP <= 0 {
		return nil
	}
	ipLimit := perMinuteLimit(factor+"|ip|"+ip, settings.PerIP, false)
	ipLimit.kind = shared

	return []limit{ipLimit}
}

// factorLimits are the limits a sign in with a factor that names its user
// by the username runs under, as the PHP package's Throttle::limitsFor()
// gives a primary factor (the Rust crate's limits_for_factor): the
// password, or a primary factor of the application's own whose
// IdentifiedBy has Config.Username, each counting under its own key. They're in the order the PHP package checks them: the
// address first, so an attempt it refuses is never counted against the
// account. known says whether the browser is one the account has signed in
// from, and devices whether Features.Devices is on. cleared is the mark the
// account's limits were last cleared under, which the account's minute
// counts under, so clearing it starts that over.
func factorLimits(settings Limits, devices bool, factor, typed, ip string, owner *account, known bool, cleared string) []limit {
	known = known && owner != nil
	name := "name:" + typed
	if owner != nil {
		name = owner.key()
	}
	// A known browser's buckets are told apart before the name, not after
	// it: a suffix would let a name typed with "|known" on the end share
	// them.
	perAccount, perName, suffix := "|account|", "|consecutive|", ""
	if known {
		perAccount, perName, suffix = "|account-known|", "|consecutive-known|", "|known"
	}
	counts := consecutiveFor(settings, devices, false, factor, owner, known)

	var limits []limit
	if settings.PerIP > 0 {
		key := factor + "|ip|" + ip
		if known {
			key += "|account|" + name
		}
		ipLimit := perMinuteLimit(key, settings.PerIP, false)
		ipLimit.kind = shared
		limits = append(limits, ipLimit)
	}

	typedLimit := perMinuteLimit(factor+perAccount+"typed:"+typed, settings.PerAccount, true)
	typedLimit.holdAfter = int64(settings.LockAfter)
	limits = append(limits, typedLimit)

	if counts != nil {
		share := int64(math.MaxInt64)
		if counts.share > 0 {
			share = counts.share
		}
		limits = append(limits, limit{
			key:   factor + perName + "typed:" + typed,
			max:   share,
			decay: settings.RememberNamesFor,
			kind:  named,
		})
	}

	accountLimit := perMinuteLimit(factor+perAccount+name+"|cleared|"+cleared, settings.PerAccount, false)
	accountLimit.quiet = true
	accountLimit.unowned = owner == nil
	accountLimit.holdAfter = int64(settings.LockAfter)
	limits = append(limits, accountLimit)

	if counts != nil {
		limits = append(limits, limit{
			key:      factor + "|consecutive" + suffix,
			max:      math.MaxInt64,
			kind:     consecutive,
			quiet:    true,
			unowned:  owner == nil,
			failures: counts,
		})
	}

	return limits
}

// consecutiveFor returns the failures in a row the factor allows, or nil
// when nothing counts them: no cap, and no LockAfter to hold it either,
// which only holds a factor that can start a sign in.
// A browser the account hasn't signed in from may make
// ConsecutiveElsewhere of them, but only with devices on, as the PHP
// package's Throttle::consecutive(): without them no browser is known, so
// nothing is kept back for the owner's and the whole cap is shared.
func consecutiveFor(settings Limits, devices, emailCodesSignIn bool, factor string, owner *account, known bool) *failureCount {
	if settings.Consecutive <= 0 && (settings.LockAfter <= 0 || !startsSignInFor(emailCodesSignIn, factor)) {
		return nil
	}

	counts := &failureCount{factor: factor, authenticator: factor, known: known}
	if owner != nil {
		counts.owner = *owner
		counts.owned = true
	}
	if settings.Consecutive > 0 {
		counts.cap = int64(settings.Consecutive)
		counts.share = counts.cap
		if devices && !known && settings.ConsecutiveElsewhere > 0 {
			counts.share = min(int64(settings.ConsecutiveElsewhere), counts.cap)
		}
	}

	return counts
}

// throttle runs an attempt under its limits, as the PHP package's
// EnsureNotThrottled step does. check looks at the proof, true when it's
// right, and isn't called when a limit refuses the attempt. A wrong proof
// calls onFailed with refused false (the caller announces FactorFailed),
// and a refusal a limit made quietly calls it with refused true and how
// long until the lock lets one through (the caller announces a Lockout
// where FactorFailed would have been, as the PHP package announces it).
// Either way it's called once the failure is counted, so a listener that
// fails can't keep it from counting.
func throttle(ctx context.Context, limits []limit, settings Limits, check func() (bool, error), onFailed func(refused bool, retryAfter *int64) error) (outcome, error) {
	var quiet, announced []limit
	for _, l := range limits {
		if l.quiet {
			quiet = append(quiet, l)
		} else {
			announced = append(announced, l)
		}
	}

	// With no quiet limit there's nothing behind the ones that say so: an
	// attempt one of them refuses is counted against none.
	if len(quiet) == 0 {
		refusing, err := hitAll(ctx, announced)
		if err != nil {
			return outcome{}, err
		}
		if refusing >= 0 {
			wait, err := retryAfter(ctx, announced[refusing])

			return outcome{result: lockedOut, retryAfter: wait}, err
		}

		return counted(ctx, announced, settings, nil, check, onFailed)
	}

	var sharedLimits, namedLimits []limit
	for _, l := range announced {
		if l.isAccount() {
			namedLimits = append(namedLimits, l)
		} else {
			sharedLimits = append(sharedLimits, l)
		}
	}

	// The address first, so an attempt it refuses is never counted against
	// the account.
	refusing, err := hitAll(ctx, sharedLimits)
	if err != nil {
		return outcome{}, err
	}
	if refusing >= 0 {
		wait, err := retryAfter(ctx, sharedLimits[refusing])

		return outcome{result: lockedOut, retryAfter: wait}, err
	}

	// A typed name that's refused says so, but only once the attempt has
	// failed: whether a name is refused goes only by what was tried under
	// it. The account behind it has limits of its own, and those decide
	// whether the password is looked at. So an owner who has just reset
	// their password gets in with it under a name someone else got
	// refused.
	var held *refusal
	refusing, err = hitAll(ctx, namedLimits)
	if err != nil {
		return outcome{}, err
	}
	if refusing >= 0 {
		wait, err := retryAfter(ctx, namedLimits[refusing])
		if err != nil {
			return outcome{}, err
		}
		held = &refusal{wait}
	}
	counting := sharedLimits
	if held == nil {
		counting = append(counting, namedLimits...)
	}

	// A quiet limit's refusal isn't answered here. The attempt carries on,
	// to fail like a wrong password and count like one against the limits
	// that let it through.
	var refused *refusal
	refusing, err = hitAll(ctx, quiet)
	if err != nil {
		return outcome{}, err
	}
	switch {
	case refusing >= 0:
		wait, err := retryAfter(ctx, quiet[refusing])
		if err != nil {
			return outcome{}, err
		}
		refused = &refusal{wait}
	case held != nil && allUnowned(quiet):
		// Nobody is behind the name, so there's no password to look at:
		// refused like an account whose own limits are used up.
		refused = held
	default:
		counting = append(counting, quiet...)
	}

	result, err := counted(ctx, counting, settings, refused, check, onFailed)
	if err != nil {
		return result, err
	}

	// A name that was refused stays so when the attempt goes through, and
	// says so when it fails.
	if result.result == failed && held != nil {
		return outcome{result: lockedOut, retryAfter: held.wait, announced: refused != nil, accountLocked: result.accountLocked}, nil
	}

	return result, nil
}

// refusal is a limit's refusal: how long until it lets one through, or nil
// when waiting won't.
type refusal struct {
	wait *int64
}

func allUnowned(limits []limit) bool {
	for _, l := range limits {
		if !l.isAccount() || !l.unowned {
			return false
		}
	}

	return true
}

// counted looks at the proof, unless a limit refused the attempt, and
// settles the limits by how it went.
func counted(ctx context.Context, limits []limit, settings Limits, refused *refusal, check func() (bool, error), onFailed func(bool, *int64) error) (outcome, error) {
	right := false
	var err error
	if refused == nil {
		right, err = check()
	}

	if err != nil {
		// Neither right nor wrong: a failure in a row counted going in is
		// given back. The per-minute counts keep it.
		if released := release(ctx, limits); released != nil {
			return outcome{}, released
		}

		return outcome{}, err
	}

	if right {
		return outcome{result: verified}, succeeded(ctx, limits)
	}

	locked, err := countFailure(ctx, limits, settings)
	if err != nil {
		return outcome{}, err
	}

	if refused != nil {
		return outcome{result: failed, accountLocked: locked}, onFailed(true, refused.wait)
	}

	return outcome{result: failed, accountLocked: locked}, onFailed(false, nil)
}

// hitAll counts an attempt against the limits before its proof is looked
// at, so overlapping requests can't all slip under one while they're
// checked. It returns the index of the limit that refuses it, or -1. One a
// limit refuses is counted against none.
func hitAll(ctx context.Context, limits []limit) (int, error) {
	for i, l := range limits {
		var refused bool
		var err error
		switch l.kind {
		case consecutive:
			refused, err = l.failures.refuses(ctx)
		case named:
			refused, err = tooManyAttempts(ctx, keyOf(l.key), l.max)
			if err == nil && !refused {
				refused, err = tooManyAttempts(ctx, lockOf(l.key), 1)
			}
		default:
			refused, err = tooManyAttempts(ctx, lockOf(l.key), 1)
		}
		if err != nil {
			return -1, err
		}
		if refused {
			return i, nil
		}
	}

	for i, l := range limits {
		var allowed bool
		var err error
		switch l.kind {
		case consecutive:
			allowed, err = l.failures.reserve(ctx)
		case named:
			// Counted when it fails, so it's failures in a row: no window
			// and no lock of its own, just refused at the cap.
			allowed = true
		default:
			var hits int64
			hits, err = hit(ctx, keyOf(l.key), l.decay)
			allowed = hits <= l.max
		}
		if err != nil {
			return -1, err
		}
		if !allowed {
			if err := release(ctx, limits); err != nil {
				return -1, err
			}

			return i, nil
		}
	}

	return -1, nil
}

// retryAfter is how many seconds until a limit that refused an attempt
// would let one through, or nil when waiting won't: the password is
// refused until its failures in a row are cleared.
func retryAfter(ctx context.Context, l limit) (*int64, error) {
	if l.kind == consecutive {
		return nil, nil
	}

	locked, err := availableIn(ctx, lockOf(l.key))
	if err != nil {
		return nil, err
	}
	counting, err := availableIn(ctx, keyOf(l.key))
	if err != nil {
		return nil, err
	}
	wait := max(locked, counting)

	return &wait, nil
}

// countFailure counts a failed attempt. A limit that has reached its count
// is locked, each lock twice as long as the last up to LongestLock
// (LongestIPLock for an address), and the lockouts are counted for a day.
// The failure is also one more in a row, and with LockAfter that many
// lockouts in a day hold the account as if it had used its failures in a
// row up. It reports whether this failure got the password refused for the
// account until its limits are cleared.
func countFailure(ctx context.Context, limits []limit, settings Limits) (bool, error) {
	hold, heldName := false, false

	for _, l := range limits {
		key := keyOf(l.key)

		switch l.kind {
		case consecutive:
			continue
		case named:
			if _, err := hit(ctx, key, l.decay); err != nil {
				return false, err
			}

			continue
		}

		attempts, err := attemptsAt(ctx, key)
		if err != nil {
			return false, err
		}
		if attempts < l.max {
			continue
		}

		lockouts, err := hit(ctx, key+":lockouts", lockoutsFor)
		if err != nil {
			return false, err
		}
		longest := settings.LongestLock
		if l.kind == shared {
			longest = settings.LongestIPLock
		}
		if _, err := hit(ctx, lockOf(l.key), lockLength(l.decay, lockouts, longest)); err != nil {
			return false, err
		}
		if err := clearRate(ctx, key); err != nil {
			return false, err
		}

		reached := l.holdAfter > 0 && lockouts >= l.holdAfter
		hold = hold || reached && !l.typed
		heldName = heldName || reached && l.typed
	}

	// After the locks, which decide whether to hold.
	locked := false
	for _, l := range limits {
		switch {
		case l.kind == named && heldName:
			if _, err := hit(ctx, lockOf(l.key), l.decay); err != nil {
				return false, err
			}
		case l.kind == consecutive:
			marked, err := l.failures.failed(ctx, hold)
			if err != nil {
				return false, err
			}
			locked = locked || marked
		}
	}

	return locked, nil
}

// lockLength is how long the lock after lockouts lockouts in a day lasts:
// twice the last, up to longest.
func lockLength(decay time.Duration, lockouts int64, longest time.Duration) time.Duration {
	length := decay
	for range max(lockouts-1, 0) {
		if length >= longest {
			break
		}
		length *= 2
	}

	return min(length, longest)
}

// succeeded settles the limits of an attempt that succeeded. The account's
// counts are cleared. An address only takes back its own attempt, so one
// account signing in can't reset it for the others. A typed name keeps its
// failures, as clearing them would show which names have an account, and
// only gives back the attempt that succeeded. A minute that attempt opened
// is forgotten altogether, as a name nobody has would have no minute
// running: the PHP package's Throttle::succeeded() clears a typed name's
// count of one, so the next browser to try the name starts at nothing.
func succeeded(ctx context.Context, limits []limit) error {
	for _, l := range limits {
		key := keyOf(l.key)

		switch {
		case l.kind == consecutive:
			if err := l.failures.succeeded(ctx); err != nil {
				return err
			}
		case l.kind == named:
		case l.kind == perMinute && l.typed:
			attempts, err := attemptsAt(ctx, key)
			if err != nil {
				return err
			}
			if attempts > 1 {
				if _, _, err := cache.Increment(ctx, key, -1); err != nil {
					return err
				}

				continue
			}
			if err := clearRate(ctx, key); err != nil {
				return err
			}
		case l.kind == perMinute:
			if err := clearRate(ctx, key); err != nil {
				return err
			}
		case l.kind == shared:
			attempts, err := attemptsAt(ctx, key)
			if err != nil {
				return err
			}
			if attempts > 0 {
				if _, _, err := cache.Increment(ctx, key, -1); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

// release gives back a failure in a row counted going in, for an attempt
// that ended without its proof found right or wrong.
func release(ctx context.Context, limits []limit) error {
	for _, l := range limits {
		if l.kind == consecutive {
			if err := l.failures.release(ctx); err != nil {
				return err
			}
		}
	}

	return nil
}

// keyOf is the cache key a limit counts under: a short prefix and a hash,
// as the PHP package keys them, so it fits a store with short keys whatever
// the username.
func keyOf(limit string) string {
	sum := sha1.Sum([]byte(limit))

	return "keyring:" + hex.EncodeToString(sum[:])
}

func lockOf(limit string) string {
	return keyOf(limit) + ":locked"
}

// markKey is the cache key of one of an account's marks.
func markKey(kind, account string) string {
	sum := sha1.Sum([]byte(account))

	return "keyring:" + kind + ":" + hex.EncodeToString(sum[:])
}

// knownSince is when the account's browsers were last forgotten, in Unix
// seconds, or 0 when they never were: a device has to have signed in since
// to count as known. It's read for a name nobody has too, so it costs what
// a real one does.
func knownSince(ctx context.Context, account string) (int64, error) {
	since, _, err := cache.Get[int64](ctx, markKey("known-since", account))

	return since, err
}

// clearedMark is the mark the account's limits were last cleared under, or
// "" when they never were. It's read for a name nobody has too.
func clearedMark(ctx context.Context, account string) (string, error) {
	mark, _, err := cache.Get[string](ctx, markKey("cleared", account))

	return mark, err
}

// ClearAccount starts the user's sign-in limits over, as the PHP package's
// Throttle::clearAccount() does when a password is reset: the account's
// minute counts and locks, for its known browsers and everyone else's, and
// the failures in a row on the factors that can start a sign in (the
// password, passkeys, single sign-on links and the application's own
// primary factors), with whatever they had got
// refused. A password refused for too many failures in a row stays refused
// until this is called. Call it from a support tool once the owner has
// proved who they are some other way, say: nothing here checks who asked.
//
// It leaves the counts under the names typed for the account, which run
// out by themselves (the right password still gets past a refused name),
// and the limits on an IP address, or a reset would be a way round them.
//
// The minute counts and locks aren't deleted: they're counted under a mark
// this replaces with a new random one, so the old ones are left to run out.
func (k *Keyring[U]) ClearAccount(ctx context.Context, user *U) error {
	owner := accountOf(k.config, user)

	// Never the same twice, so no lock outlasts the mark it was made under
	// and comes back with a later one.
	if err := cache.Put(ctx, markKey("cleared", owner.key()), str.Random(16), marksLast); err != nil {
		return err
	}

	// The factors that can start a sign in, whose limits are the
	// account's, as the PHP package's clearAccount() takes them: emailed
	// codes when they sign in on their own, and the application's own
	// primary factors too.
	factors := []string{"password", "passkey", "sso"}
	if k.config.emailSignsIn() {
		factors = append(factors, "email-code")
	}
	factors = append(factors, k.config.primaryKeys()...)

	return forgetFailures(ctx, owner, factors...)
}

// clearFactor clears the rate limits and failures in a row for one factor
// of user, as the PHP package's Throttle::clearFactor() does: a factor
// that can start a sign in shares its limits with the others that can, so
// they're all cleared via ClearAccount. A second factor's limits aren't
// under the cleared mark, so its account and known-browser minute counts,
// lockout counts, locks and failure counts are cleared directly.
func (k *Keyring[U]) clearFactor(ctx context.Context, user *U, factor string) error {
	if k.startsSignIn(factor) {
		return k.ClearAccount(ctx, user)
	}

	owner := accountOf(k.config, user)
	name := owner.key()

	for _, bucket := range []string{"|account|", "|account-known|"} {
		limit := factor + bucket + name
		for _, key := range []string{keyOf(limit), keyOf(limit) + ":lockouts", lockOf(limit)} {
			if err := clearRate(ctx, key); err != nil {
				return err
			}
		}
	}

	return forgetFailures(ctx, owner, factor)
}

// Laravel's RateLimiter, on the cache: a count that expires a window after
// its first hit, and a timer that says when.

func timerOf(key string) string {
	return key + ":timer"
}

func attemptsAt(ctx context.Context, key string) (int64, error) {
	count, _, err := cache.Get[int64](ctx, key)

	return max(count, 0), err
}

func tooManyAttempts(ctx context.Context, key string, max int64) (bool, error) {
	attempts, err := attemptsAt(ctx, key)
	if err != nil || attempts < max {
		return false, err
	}

	timing, err := cache.Has(ctx, timerOf(key))
	if err != nil || timing {
		return timing, err
	}

	return false, clearRate(ctx, key)
}

// hit counts a hit, starting the window if there's none, and returns the
// count.
func hit(ctx context.Context, key string, decay time.Duration) (int64, error) {
	decay = max(decay, time.Second)
	availableAt := date.Now(ctx).Add(decay).Unix()

	if _, err := cache.Add(ctx, timerOf(key), availableAt, decay); err != nil {
		return 0, err
	}

	return cache.IncrementOrAdd(ctx, key, 1, decay)
}

// availableIn is how many seconds are left of the key's window.
func availableIn(ctx context.Context, key string) (int64, error) {
	at, _, err := cache.Get[int64](ctx, timerOf(key))
	if err != nil {
		return 0, err
	}

	return max(at-date.Now(ctx).Unix(), 0), nil
}

func clearRate(ctx context.Context, key string) error {
	if err := cache.Forget(ctx, key); err != nil {
		return err
	}

	return cache.Forget(ctx, timerOf(key))
}
