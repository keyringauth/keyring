package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// Users held until they choose a new password, as the PHP package's
// PasswordHolds, in its keyring_password_holds table. NIST SP 800-63B-4
// (Sec. 3.1.1.2) never has passwords changed on a schedule, and always has
// one changed when there's evidence it was compromised.
//
// A hold is a row, not something in the session or the cache, so signing
// out and in again doesn't shake it off and clearing the cache doesn't
// lift it. Only a new password does, however it's set: a change, or a
// reset. Not the password it was placed over, chosen again after another:
// the hold keeps that password's hash, and a lifted hold keeps it for
// keepLiftedFor.

// holdClearKey is where a session keeps who it last found without a hold,
// and when, to look again later, as the PHP package's PasswordHolds::CLEAR.
const holdClearKey = "keyring.password_hold_clear"

// holdRecheck is how long a session goes on trusting that there was no
// hold, in seconds.
const holdRecheck = 60

// keepLiftedFor is how long a lifted hold keeps the password it was placed
// over, as the PHP package's PasswordHold::KEEP_LIFTED_FOR: 365 days.
const keepLiftedFor = 365 * 24 * time.Hour

// holdClear is who a session last found without a hold, and when, in Unix
// seconds.
type holdClear struct {
	User int64 `json:"user"`
	At   int64 `json:"at"`
}

// RequirePasswordChange holds the user until they choose a new password,
// as the PHP package's Keyring::requirePasswordChange(), for evidence that
// someone else knows it: their sessions are kept to changing it
// ([RequirePasswordChange]) until they have, with a change or a reset. It
// reports whether they're held: a user without a password isn't, nor one
// who may not have one ([Keyring.AllowPasswordsWhen], Factors.Password
// off), as a hold would only lock them out. One hold is enough, however often the evidence
// turns up; reason, what it was placed for, or "" for nothing, is kept
// with a new one. PasswordChangeRequired is dispatched when the hold is
// new, or a lifted one is put back in force over the password the user has
// now.
//
// A session that found no hold in the last minute finds this one when the
// minute is up. Given the request (a *web.Request is a context.Context),
// its own session finds it straight away.
func (k *Keyring[U]) RequirePasswordChange(ctx context.Context, user *U, reason string) (bool, error) {
	password := k.passwordOf(ctx, user)
	if password == "" {
		return false, nil
	}

	// This request's session may just have been told there was none.
	if r, ok := ctx.(*web.Request); ok && r.HasSession() {
		r.Session().Forget(holdClearKey)
	}

	owner := accountOf(k.config, user)
	now := storedNow(ctx)
	var kept any
	if reason != "" {
		kept = reason
	}

	// Looked for first, so a hold already there doesn't cost a refused
	// insert. Two requests that both find none still make one between
	// them: the second's insert is refused by the unique index, in a
	// savepoint of its own so a transaction the caller has open stays
	// usable on PostgreSQL.
	exists, err := holdsOf(owner).Exists(ctx)
	if err != nil {
		return false, err
	}
	placed := false
	if !exists {
		err := db.Transaction(ctx, func(ctx context.Context) error {
			return db.Table("keyring_password_holds").Insert(ctx, db.Values{
				"id":                   strings.ToLower(str.ULID()),
				"authenticatable_type": owner.kind,
				"authenticatable_id":   owner.id,
				"reason":               kept,
				"password":             password,
				"created_at":           now,
				"updated_at":           now,
			})
		})
		switch {
		case err == nil:
			placed = true
		case !db.IsUniqueViolation(err):
			return false, err
		}
	}

	// A lifted one is put back in force over the password the account has
	// now, once, however many requests find it at once.
	if !placed {
		restored, err := holdsOf(owner).WhereNotNull("lifted_at").Update(ctx, db.Values{
			"reason": kept, "password": password, "lifted_at": nil, "created_at": now, "updated_at": now,
		})
		if err != nil {
			return false, err
		}
		placed = restored > 0
	}

	if placed {
		if err := event.Dispatch(ctx, PasswordChangeRequired[U]{User: user, Reason: reason}); err != nil {
			return true, err
		}
	}

	return true, nil
}

// RequiresPasswordChange reports whether the user is held until they
// choose a new password, as the PHP package's
// Keyring::requiresPasswordChange(): they have a password, and a hold in
// force.
func (k *Keyring[U]) RequiresPasswordChange(ctx context.Context, user *U) (bool, error) {
	return holdsUser(ctx, accountOf(k.config, user), k.passwordOf(ctx, user))
}

// PasswordChangeReason is why the user is held, as the PHP package's
// PasswordHolds::reason(): what the hold in force was placed for, or ""
// when it was given no reason, or there's no hold.
func (k *Keyring[U]) PasswordChangeReason(ctx context.Context, user *U) (string, error) {
	reason, err := inForce(accountOf(k.config, user)).Value[*string](ctx, "reason")
	if _, none := errors.AsType[*db.NotFoundError](err); none {
		return "", nil
	}
	if err != nil || reason == nil {
		return "", err
	}

	return *reason, nil
}

// CancelPasswordChange lets the user go without a new password, as the PHP
// package's Keyring::cancelPasswordChange(): the evidence was wrong. The
// hold is forgotten altogether, the password it was placed over with it.
func (k *Keyring[U]) CancelPasswordChange(ctx context.Context, user *U) error {
	_, err := holdsOf(accountOf(k.config, user)).Delete(ctx)

	return err
}

// holdsOf is a query for the owner's hold, in force or lifted.
func holdsOf(owner account) *db.Query {
	return db.Table("keyring_password_holds").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id)
}

// inForce is a query for the owner's hold in force.
func inForce(owner account) *db.Query {
	return holdsOf(owner).WhereNull("lifted_at")
}

// holdsUser reports whether an account whose password hash is password is
// held: a hold on an account with no password counts for nothing. It's
// read from the writer, so a hold placed a moment ago holds the user
// straight away, however far behind a read replica is.
func holdsUser(ctx context.Context, owner account, password string) (bool, error) {
	if password == "" {
		return false, nil
	}

	return inForce(owner).Exists(db.Writer(ctx))
}

// holdsSession reports whether the signed-in user is held, asked on every
// request, as the PHP package's PasswordHolds::holdsSession(). The answer
// "no" is kept in the session for a minute, so a signed-in page view isn't
// a query each time: a hold placed from elsewhere reaches a session within
// that minute. "Yes" is asked again every time, so the session is let go
// the moment the password changes.
func (k *Keyring[U]) holdsSession(r *web.Request, user *U) (bool, error) {
	id, now := idOf(user), unixNow(r)
	if clear, ok := r.Session().Value[holdClear](holdClearKey); ok && clear.User == id && now-clear.At < holdRecheck {
		return false, nil
	}

	held, err := holdsUser(r, accountOf(k.config, user), k.passwordOf(r, user))
	if err != nil || held {
		return held, err
	}
	r.Session().Put(holdClearKey, holdClear{User: id, At: now})

	return false, nil
}

// heldPassword is the hash of the password the owner was held over, by a
// hold in force or one lifted less than keepLiftedFor ago, or "": choosing
// it again changes nothing, however many passwords came in between. A hold
// that can't be read is an error, as the PHP package's throws: taken for
// none, a change would lift a hold it never looked at.
func heldPassword(ctx context.Context, owner account) (string, error) {
	since := storedNow(ctx).Add(-keepLiftedFor)
	held, err := holdsOf(owner).
		WhereGroup(func(q *db.Query) *db.Query {
			return q.WhereNull("lifted_at").OrWhere("lifted_at", ">=", since)
		}).
		Value[*string](ctx, "password")
	if _, none := errors.AsType[*db.NotFoundError](err); none {
		return "", nil
	}
	if err != nil || held == nil {
		return "", err
	}

	return *held, nil
}

// liftHold lets the owner go: their password changed. The hold is kept,
// lifted, so the password it was placed over is still known for a while.
// before is the hash the password had until it changed, which while the
// hold was in force is the held one: it's kept for a hold placed before
// holds kept their password, which has none.
func liftHold(ctx context.Context, owner account, before string) error {
	now := storedNow(ctx)
	if before != "" {
		if _, err := inForce(owner).WhereNull("password").Update(ctx, db.Values{"password": before, "updated_at": now}); err != nil {
			return err
		}
	}
	_, err := inForce(owner).Update(ctx, db.Values{"lifted_at": now, "updated_at": now})

	return err
}

// restoreHold puts a lifted hold back in force, as a reset to the password
// it was placed over leaves the account where it was, and says so with
// PasswordChangeRequired.
func (k *Keyring[U]) restoreHold(ctx context.Context, user *U) error {
	owner := accountOf(k.config, user)
	reason, err := holdsOf(owner).WhereNotNull("lifted_at").Value[*string](ctx, "reason")
	if _, none := errors.AsType[*db.NotFoundError](err); none {
		return nil
	}
	if err != nil {
		return err
	}

	restored, err := holdsOf(owner).WhereNotNull("lifted_at").Update(ctx, db.Values{"lifted_at": nil, "updated_at": storedNow(ctx)})
	if err != nil || restored == 0 {
		return err
	}
	if r, ok := ctx.(*web.Request); ok && r.HasSession() {
		r.Session().Forget(holdClearKey)
	}

	said := ""
	if reason != nil {
		said = *reason
	}

	return event.Dispatch(ctx, PasswordChangeRequired[U]{User: user, Reason: said})
}

// RequirePasswordChange is the middleware that keeps a user who has to
// choose a new password ([Keyring.RequirePasswordChange]) to the page
// where they do, [Config.PasswordChangeURL], until they have, as the PHP
// package's RequirePasswordChange: a JSON request is the 403
// change-password, with that page as its redirect, and a page visit is
// sent there, the page it was going to kept to carry on to once the
// password has changed.
//
// Guests are let through, and so are the routes a held user still needs:
// changing the password (user-password.update), confirming
// (keyring.confirm.*), signing out (logout) and verifying their email
// (verification.*), by their names, the PasswordChangeURL page itself for
// every method, and the routes [Config.PasswordChangeExcept] names. So is
// a browser impersonating the user: only they can choose their password.
// Keyring appends it to the web group after [AuthenticateSession], unless
// [Sessions.Middleware] is off: then add both, this one inside.
type RequirePasswordChange[U auth.Authenticatable] struct{}

// passwordChangeExcept are the routes a held user still needs, as the PHP
// package's RequirePasswordChange::$except. A browser impersonating
// someone isn't held either, nor is an identity
// provider's callback for a confirm (confirmsAtProvider).
var passwordChangeExcept = []string{"user-password.update", "keyring.confirm.*", "keyring.sso.confirm", "logout", "verification.*"}

// Handle lets the request through, unless its user is held.
func (RequirePasswordChange[U]) Handle(r *web.Request, next web.Next) *web.Response {
	if !r.HasSession() || !hasGuard(r) {
		return next(r)
	}
	user := auth.User[U](r)
	k := From[U](r)
	// A browser impersonating someone isn't held: only the user can choose
	// their password, and the impersonator can't.
	if user == nil || parkedOf(r) != nil || k.passwordChangeExcepted(r) || k.confirmsAtProvider(r, user) {
		return next(r)
	}

	held, err := k.holdsSession(r, user)
	if err != nil {
		return web.Fail(err)
	}
	if !held {
		return next(r)
	}

	// Saved here rather than in the answer, so the new password carries
	// them on to it.
	k.rememberDetour(r, user, passwordChangeDetour, "", nil)

	return k.passwordChangeRequired(r)
}

// passwordChangeExcepted reports whether a held user may reach the route
// all the same. The page they're sent to is let through for every method,
// so a form that posts back to its own address works too. An entry of
// PasswordChangeExcept that's empty is skipped.
func (k *Keyring[U]) passwordChangeExcepted(r *web.Request) bool {
	if r.RouteIs(passwordChangeExcept...) {
		return true
	}
	for _, name := range k.config.PasswordChangeExcept {
		if name != "" && r.RouteIs(name) {
			return true
		}
	}

	return k.config.PasswordChangeURL != "" && r.Is(pathOf(k.config.PasswordChangeURL))
}

// confirmsAtProvider reports whether this is an identity provider's
// callback for a confirm this browser started, as the PHP package's
// RequirePasswordChange::confirmsAtProvider(). One whose request expired
// is let through too, as is one this browser has no request for while a
// confirm is in progress, which the callback takes for a confirm: none of
// them can finish, and the callback only answers them with a failure that
// sends the user back to the confirm page. Its callback for a link stays
// held, as starting one is: a link is a new sign-in method, and the
// password that might have let someone in is still the one they have.
func (k *Keyring[U]) confirmsAtProvider(r *web.Request, user *U) bool {
	provider := r.PathValue("provider")
	if !r.RouteIs("keyring.sso.callback") || !k.config.SSO.has(provider) {
		return false
	}
	// Read as the callback reads it: a provider that posts back has its
	// state in what the one-time key holds, not the query string.
	received, err := k.receivedSSO(r, provider)
	if err != nil {
		return false
	}
	state, ok := received.String("state")
	if !ok || state == "" {
		return false
	}

	if pending := peekPendingSSO(r, state); pending != nil {
		return pending.Purpose == ssoConfirm
	}
	current, _, err := k.currentAttempt(r, purposeConfirm, idOf(user))

	return err == nil && current != nil
}

// passwordChangeRequired is the PHP package's
// PasswordChangeRequiredResponse: a JSON request is a 403 naming
// PasswordChangeURL as it's set, and a page visit is sent there with the
// change-password status, or answered 403 when there's no such page, or
// it's this one, which would only go round in a loop.
func (k *Keyring[U]) passwordChangeRequired(r *web.Request) *web.Response {
	page := k.config.PasswordChangeURL
	message := statusMessages["change-password"]
	if wantsJSON(r) {
		return web.JSON(struct {
			Status   string  `json:"status"`
			Message  string  `json:"message"`
			Redirect *string `json:"redirect"`
		}{"change-password", message, nullable(page)}).WithStatus(http.StatusForbidden)
	}

	if page == "" || r.Is(pathOf(page)) {
		return web.Fail(&web.Error{Status: http.StatusForbidden, Message: message})
	}

	return web.Redirect(siteURL(r, page)).With("status", "change-password")
}

// pathOf is a URL's path as Laravel's Uri::path() gives it, without the
// slashes around it, or "/" for the root.
func pathOf(link string) string {
	path := link
	if parsed, err := url.Parse(link); err == nil {
		path = parsed.Path
	}
	if path = strings.Trim(path, "/"); path == "" {
		return "/"
	}

	return path
}

// Where a user was going when Keyring sent them off to choose a new
// password, to carry on there once they have, as the PHP package's
// Detours. Kept as {url, user, at} under Keyring's own keys, never
// url.intended: the sign in just used that up, and the application writes
// to it too. It's saved only for a page the browser navigated to, so an
// image, a fetch() or a prefetch can't take its place, and it's only
// handed back on this site, to the user it was saved for, within the hour.
// A page saved with the requirement that sent the user away to enroll
// (enrollFirst) is handed back once their sign-in methods could confirm it
// (pullDetour).

// passwordChangeDetour and enrollmentDetour are where a user was going
// when held to choose a new password, and when sent to enroll, as the PHP
// package's Detours::PASSWORD_CHANGE and Detours::ENROLLMENT.
const (
	passwordChangeDetour = "keyring.continue_after_password_change"
	enrollmentDetour     = "keyring.continue_after_enrollment"
)

// detourLifetime is how long a saved page stays worth going back to, in
// seconds.
const detourLifetime = 3600

// ownRoutes are Keyring's own pages, and the ones it sends users to: none
// is a place to come back to. Pages emailed links open are left out too:
// their URL holds the link's token or signature.
var ownRoutes = []string{"keyring.*", "login", "register", "password.*", "verification.*", "logout", "user-password.update"}

// detour is a page saved to carry on to.
type detour struct {
	URL  string      `json:"url"`
	User detourOwner `json:"user"`
	At   int64       `json:"at"`
	// Requirement is what sent the user away to enroll, which the account
	// has to be able to meet before the page is handed back, or nil.
	Requirement *requirement `json:"requirement,omitempty"`
}

// detourOwner is who a page was saved for, as the session registry tells
// users apart: Config.SessionUserType, and the ID.
type detourOwner struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// detourOwnerOf is the user as a detour names them.
func (k *Keyring[U]) detourOwnerOf(user *U) detourOwner {
	owner := accountOf(k.config, user)

	return detourOwner{Type: owner.sessionKind, ID: owner.sessionUserID()}
}

// rememberDetour saves where this request was going under key, as the PHP
// package's Detours::remember(): the page itself, or for one of Keyring's
// own pages only the page it says it was there for (page), if the browser
// navigated to it. Anything off this site, or on the page the detour sends
// users to, leaves what's saved alone. With a requirement, the page is
// only handed back once the account can meet it: what sent the user away,
// so meeting less would only send them back.
func (k *Keyring[U]) rememberDetour(r *web.Request, user *U, key, page string, required *requirement) {
	if !isNavigation(r) {
		return
	}
	if page == "" {
		if r.RouteIs(ownRoutes...) {
			return
		}
		page = r.FullURL()
	}
	if !onSite(r, page) || k.isDetourDestination(key, page) {
		return
	}

	r.Session().Put(key, detour{URL: page, User: k.detourOwnerOf(user), At: unixNow(r), Requirement: required})
}

// pullDetour is the page saved under key, if it's still one to go to for
// the user, or "", as the PHP package's Detours::pull(). A page saved with
// the requirement that sent the user away (enrollment's) is only handed
// back once their sign-in methods, recovery codes aside, could confirm it,
// as StepUp asks, so a page handed back sends them to confirm rather than
// back to enroll; until then it stays saved, for the sign-in method that
// meets it. Anything else is forgotten either way, and a requirement that
// can't be read refuses the page.
func (k *Keyring[U]) pullDetour(r *web.Request, user *U, key string) (string, error) {
	if !r.Session().Has(key) {
		return "", nil
	}
	raw, _ := r.Session().Value[map[string]any](key)
	saved, ok := r.Session().Value[detour](key)
	r.Session().Forget(key)
	if !ok {
		return "", nil
	}

	age := unixNow(r) - saved.At
	if saved.URL == "" || saved.User != k.detourOwnerOf(user) || age < 0 || age > detourLifetime || !onSite(r, saved.URL) {
		return "", nil
	}

	asked, has := raw["requirement"]
	if !has {
		return saved.URL, nil
	}
	fields, isMap := asked.(map[string]any)
	encoded, err := json.Marshal(fields)
	var required requirement
	if !isMap || err != nil || json.Unmarshal(encoded, &required) != nil {
		return "", nil
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return "", err
	}
	if u.withoutFallbacks().canConfirm(required, nil) {
		return saved.URL, nil
	}
	r.Session().Put(key, raw)

	return "", nil
}

// forgetDetours forgets both, as a new sign in does: what one account
// saved has no business reaching another.
func forgetDetours(r *web.Request) {
	r.Session().Forget(passwordChangeDetour)
	r.Session().Forget(enrollmentDetour)
}

// isDetourDestination reports whether a URL is the page the detour sends
// users to, matched by path as the middleware lets it through, as the PHP
// package's isDestination(): coming back to it would only leave them where
// they already are.
func (k *Keyring[U]) isDetourDestination(key, page string) bool {
	destination := k.config.PasswordChangeURL
	if key == enrollmentDetour {
		destination = k.config.EnrollmentURL
	}
	if destination == "" {
		return false
	}

	path := pathOf(page)
	if parsed, err := url.Parse(page); err == nil {
		// As rawurldecode() decodes it: Go's Path is decoded already.
		path = pathOf(parsed.Path)
	}

	return wildcardMatch(pathOf(destination), path)
}

// isNavigation reports whether the browser is going to this page, as the
// PHP package's Detours::isNavigation(): a GET it says is a top-level
// navigation, or an Inertia visit that isn't a prefetch or a partial
// reload. Without either header nothing tells it from an image or a
// background request.
func isNavigation(r *web.Request) bool {
	if r.Method != http.MethodGet || wantsJSON(r) || isPrefetch(r) {
		return false
	}

	if len(r.Header.Values("X-Inertia")) > 0 {
		return r.Header.Get("Purpose") != "prefetch" &&
			len(r.Header.Values("X-Inertia-Partial-Component")) == 0 &&
			len(r.Header.Values("X-Inertia-Partial-Data")) == 0
	}

	dest := r.Header.Values("Sec-Fetch-Dest")

	return r.Header.Get("Sec-Fetch-Mode") == "navigate" && (len(dest) == 0 || dest[0] == "document")
}

// isPrefetch reports whether the browser is only fetching the page ahead
// of time, or rendering it out of sight, as Laravel's prefetch() reads
// X-Moz, Purpose and Sec-Purpose, and as Chrome's "prefetch;prerender"
// says.
func isPrefetch(r *web.Request) bool {
	for _, name := range []string{"X-Moz", "Purpose", "Sec-Purpose"} {
		if strings.EqualFold(r.Header.Get(name), "prefetch") {
			return true
		}
	}

	return strings.HasPrefix(strings.ToLower(r.Header.Get("Sec-Purpose")), "prefetch")
}

// wildcardMatch reports whether value matches pattern, where each * stands
// for any text, as Laravel's Str::is().
func wildcardMatch(pattern, value string) bool {
	first, rest, wild := strings.Cut(pattern, "*")
	if !wild {
		return pattern == value
	}
	if !strings.HasPrefix(value, first) {
		return false
	}
	value = value[len(first):]

	for {
		piece, after, more := strings.Cut(rest, "*")
		if !more {
			return len(value) >= len(piece) && strings.HasSuffix(value, piece)
		}
		at := strings.Index(value, piece)
		if at < 0 {
			return false
		}
		value, rest = value[at+len(piece):], after
	}
}
