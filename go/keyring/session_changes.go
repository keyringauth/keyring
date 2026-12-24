package keyring

import (
	"crypto/md5"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// sessionChangesLimiter is the name of the PHP package's limiter on the
// changes a signed-in session makes to the account.
const sessionChangesLimiter = "keyring-session-changes"

// limitSessionChanges is the PHP package's keyring-session-changes limiter,
// as its keyring.throttle runs it: on signing out everywhere else (DELETE
// /user/sessions and /user/devices) and changing the password (PUT
// /user/password), which share the counts, listed after
// Config.ChangesMiddleware, so a request is counted only once the
// session is accepted and the fresh verification asked for is there.
//
// They're what the owner reaches for when someone else is signed in, so
// each session gets its own Limits.SessionChanges a minute, kept across the
// records it moves to (by the record it started on), and the user
// Limits.SessionChangesPerUser across all of them, so signing in again and
// again doesn't buy more. A request on a record that has ended, which
// AuthenticateSession has signed out already where it runs, draws on one
// count for all such records of the user's, so it can't spend the
// owner's.
//
// The counts are kept as Laravel's RateLimiter keeps them, a window that
// starts at the first request, under the keys its throttle middleware
// gives them. Every limit is checked before any is counted, as that
// middleware does with several, and the answer is its: a 429 "Too Many
// Attempts." with Retry-After and the X-RateLimit headers, after
// RateLimited says so, which is how the refusal reaches the security log.
// A request let through answers with the X-RateLimit headers of the limit
// with the fewest left.
type limitSessionChanges[U auth.Authenticatable] struct{}

// sessionLimit is one of the limits a request counts against.
type sessionLimit struct {
	key string
	max int64
}

func (limitSessionChanges[U]) Handle(r *web.Request, next web.Next) *web.Response {
	user := auth.User[U](r)
	if user == nil {
		return next(r)
	}

	limits, err := From[U](r).sessionChangeLimits(r, user)
	if err != nil {
		return web.Fail(err)
	}

	return throttleRequest(r, next, sessionChangesLimiter, user, limits)
}

// throttleRequest runs next unless one of limits is full, as Laravel's throttle
// middleware runs a named limiter with several limits: every limit is
// checked before any is counted, a full one answers its 429 "Too Many
// Attempts." with Retry-After and the X-RateLimit headers, after
// RateLimited says so, which is how the refusal reaches the security log,
// and a request let through answers with the X-RateLimit headers of the
// limit with the fewest left. user is whoever is signed in, or nil.
func throttleRequest[U any](r *web.Request, next web.Next, limiter string, user *U, limits []sessionLimit) *web.Response {
	for _, limit := range limits {
		refused, err := tooManyAttempts(r, limit.key, limit.max)
		if err != nil {
			return web.Fail(err)
		}
		if !refused {
			continue
		}

		retryAfter, err := availableIn(r, limit.key)
		if err != nil {
			return web.Fail(err)
		}
		if err := event.Dispatch(r, RateLimited[U]{User: user, Limiter: limiter, Route: r.Route().Name, RetryAfter: retryAfter}); err != nil {
			return web.Fail(err)
		}

		return web.Fail(&tooManyChanges{limit: limit.max, retryAfter: retryAfter, at: date.Now(r).Unix()})
	}

	for _, limit := range limits {
		if _, err := hit(r, limit.key, time.Minute); err != nil {
			return web.Fail(err)
		}
	}

	res := next(r)

	for _, limit := range limits {
		attempts, err := attemptsAt(r, limit.key)
		if err != nil {
			r.Report(err)

			continue
		}
		remaining := max(limit.max-attempts, 0)
		if reported, err := strconv.ParseInt(res.Header.Get("X-RateLimit-Remaining"), 10, 64); err == nil && reported <= remaining {
			continue
		}
		res.Header.Set("X-RateLimit-Limit", strconv.FormatInt(limit.max, 10))
		res.Header.Set("X-RateLimit-Remaining", strconv.FormatInt(remaining, 10))
	}

	return res
}

// formsLimiter, pagesLimiter and loginOptionsLimiter are the names of the
// PHP package's limiters on its form buttons, on the pages emailed links
// open, and on the options of a sign in with a passkey alone.
const (
	formsLimiter        = "keyring"
	pagesLimiter        = "keyring-pages"
	loginOptionsLimiter = "keyring-login-options"
	// providerNotificationsLimiter is the PHP package's limiter on an
	// identity provider's server-to-server notifications.
	providerNotificationsLimiter = "keyring-provider-notifications"
)

// limitForms is the PHP package's keyring limiter, as its keyring.throttle
// runs it, after the route's other checks: Limits.Forms presses a minute
// by the signed-in user, or Limits.GuestForms for a guest by the IP
// address.
type limitForms[U auth.Authenticatable] struct{}

func (limitForms[U]) Handle(r *web.Request, next web.Next) *web.Response {
	k := From[U](r)
	user := auth.User[U](r)

	limit, by := k.config.Limits.GuestForms, clientIP(r)
	if user != nil {
		limit, by = k.config.Limits.Forms, accountOf(k.config, user).key()
	}
	if limit <= 0 {
		return next(r)
	}

	return throttleRequest(r, next, formsLimiter, user, []sessionLimit{{key: throttleKey(formsLimiter, by), max: int64(limit)}})
}

// limitPages is the PHP package's keyring-pages limiter on the pages
// emailed links open: Limits.Pages a minute by the IP address. They only
// show a button, and one person can open several at once, so they don't
// draw on the presses Forms allows.
type limitPages[U auth.Authenticatable] struct{}

func (limitPages[U]) Handle(r *web.Request, next web.Next) *web.Response {
	k := From[U](r)
	if k.config.Limits.Pages <= 0 {
		return next(r)
	}

	return throttleRequest(r, next, pagesLimiter, auth.User[U](r), []sessionLimit{{key: throttleKey(pagesLimiter, clientIP(r)), max: int64(k.config.Limits.Pages)}})
}

// limitLoginOptions is the PHP package's keyring-login-options limiter on
// the options of a sign in with a passkey alone: Limits.LoginOptions a
// minute by the IP address. The login page asks for them on every load, so
// they don't draw on the sign-in limits.
type limitLoginOptions[U auth.Authenticatable] struct{}

func (limitLoginOptions[U]) Handle(r *web.Request, next web.Next) *web.Response {
	k := From[U](r)
	if k.config.Limits.LoginOptions <= 0 {
		return next(r)
	}

	return throttleRequest(r, next, loginOptionsLimiter, auth.User[U](r), []sessionLimit{{key: throttleKey(loginOptionsLimiter, clientIP(r)), max: int64(k.config.Limits.LoginOptions)}})
}

// sessionChangeLimits are the limits the request counts against, as the
// PHP package's limiter picks them.
func (k *Keyring[U]) sessionChangeLimits(r *web.Request, user *U) ([]sessionLimit, error) {
	who := accountOf(k.config, user).key()
	perSession, perUser := int64(k.config.Limits.SessionChanges), int64(k.config.Limits.SessionChangesPerUser)

	var limits []sessionLimit
	add := func(by string, max int64) {
		if max > 0 {
			limits = append(limits, sessionLimit{key: throttleKey(sessionChangesLimiter, by), max: max})
		}
	}

	origin := "none"
	if id := recordOf(r); id != "" {
		record, err := findSession(r, id)
		if err != nil {
			return nil, err
		}
		now := unixNow(r)
		if record == nil || record.RevokedAt != nil || record.ReplacedBy != nil || record.ExpiresAt <= now || record.idledOut(now, idleOf(k.config)) {
			add(who+"|ended", perSession)

			return limits, nil
		}
		origin = record.origin()
	}

	add(who+"|"+origin, perSession)
	add(who, perUser)

	return limits, nil
}

// throttleKey is the cache key Laravel's throttle middleware counts a named
// limiter's limit under: md5 of the limiter's name and the limit's key.
func throttleKey(limiter, by string) string {
	sum := md5.Sum([]byte(limiter + by))

	return hex.EncodeToString(sum[:])
}

// tooManyChanges is a request a limit refused, answered as Laravel's
// ThrottleRequestsException: a 429 with Retry-After, and the limit, none
// remaining and when it resets in the X-RateLimit headers.
type tooManyChanges struct {
	limit      int64
	retryAfter int64
	at         int64
}

func (e *tooManyChanges) Error() string {
	return "Too Many Attempts."
}

// StatusCode returns 429.
func (e *tooManyChanges) StatusCode() int {
	return http.StatusTooManyRequests
}

// Respond answers JSON as Laravel for Go answers the error, with the
// reason, "throttled", as the PHP package's Throttled does, and leaves any
// other request to it.
func (e *tooManyChanges) Respond(r *web.Request) *web.Response {
	if !r.ExpectsJSON() {
		return nil
	}

	res := web.JSON(map[string]string{"message": e.Error(), "reason": string(ReasonThrottled)}).WithStatus(e.StatusCode())
	for name, values := range e.Header() {
		res.Header[name] = values
	}

	return res
}

// Header returns the headers Laravel's throttle middleware refuses with.
func (e *tooManyChanges) Header() http.Header {
	return http.Header{
		"Retry-After":           {strconv.FormatInt(e.retryAfter, 10)},
		"X-Ratelimit-Limit":     {strconv.FormatInt(e.limit, 10)},
		"X-Ratelimit-Remaining": {"0"},
		"X-Ratelimit-Reset":     {strconv.FormatInt(e.at+e.retryAfter, 10)},
	}
}
