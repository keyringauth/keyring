package keyring

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Signing in as another user, and coming back, as the PHP package's
// Impersonation. Everything goes through Keyring's own sessions rather than
// around them:
//
//   - The impersonated session is a registered session of its own, on a new
//     session ID, that proved nothing, is never remembered and is on no
//     device. It names the impersonator and the record of their own
//     session.
//   - The impersonator's session is parked, not ended: its record stays good
//     (kept from idling out while they're active), and their "remember me"
//     cookies are left as they are. What it proved is kept aside in the
//     session (parkedProofs), where nothing reads it until they come back,
//     its levels lapsing on their own clocks as they would.
//   - Coming back takes that record still being good, the impersonator
//     still someone who may sign in, on the password they had when it
//     started, and the browser's session still the impersonation it
//     started. Otherwise the browser is signed out, and the parked record
//     ends with it. They come back at AAL1 at most, with nothing counting
//     as fresh: a page of the user's could have sent them back, so anything
//     behind AAL2 asks for their second factor again.
//
// The user's own sign-in events don't fire, so nothing that listens for a
// sign in (new device emails, risk, "last signed in") takes it for one.
// While it lasts, Keyring refuses every change to how the user signs in
// and every proof as them (RefuseWhileImpersonating), the security log
// leaves the request's address and browser off the user's entries, and
// the request risk signals don't run.

// impersonationKey is where the browser's session keeps what it needs to
// go back, the PHP package's Impersonation::KEY.
const impersonationKey = "keyring.impersonation"

// ImpersonationRefusal is why Keyring refused to start an impersonation, as
// the PHP package's ImpersonationRefusal: what [Keyring.ImpersonationRefusal]
// and [ImpersonationRefusedError].Reason say, and impersonation_refused's
// meta.reason logs. Keyring's routes answer every one of them the same, so
// the answer never says why.
type ImpersonationRefusal string

const (
	// RefusalDisabled is Features.Impersonation off.
	RefusalDisabled ImpersonationRefusal = "disabled"
	// RefusalNoCallback is the feature on, but nobody given a say in who
	// may ([Keyring.AllowImpersonationWhen]).
	RefusalNoCallback ImpersonationRefusal = "no_callback"
	// RefusalSelf is the impersonator asking to sign in as themselves.
	RefusalSelf ImpersonationRefusal = "self"
	// RefusalNotAllowed is the application's answer not being yes, or the
	// user being someone who may not sign in.
	RefusalNotAllowed ImpersonationRefusal = "not_allowed"
	// RefusalNotFound is an ID nobody has. It's only logged: it's
	// answered, and returned, as RefusalNotAllowed, so the answer doesn't
	// say which IDs have an account.
	RefusalNotFound ImpersonationRefusal = "not_found"
	// RefusalImpersonating is a session that's impersonating someone
	// already: it's one at a time.
	RefusalImpersonating ImpersonationRefusal = "impersonating"
	// RefusalUnregistered is a session with no record of Keyring's, so
	// there would be nothing to come back to.
	RefusalUnregistered ImpersonationRefusal = "unregistered"
	// RefusalBearer is an impersonator signed in with a bearer token
	// ([Features.BearerTokens]): going back relies on the browser's
	// cookies, so impersonation is kept to cookie sessions.
	RefusalBearer ImpersonationRefusal = "bearer"
)

// ImpersonationEndReason is why an impersonation ended, as the PHP package's
// ImpersonationEndReason: what [ImpersonationEnded].Reason carries and
// impersonation_ended's meta.reason logs.
type ImpersonationEndReason string

const (
	// ImpersonationEndedStopped is the impersonator stopping it on purpose.
	ImpersonationEndedStopped ImpersonationEndReason = "stopped"
	// ImpersonationEndedExpired is the impersonation's lifetime running out.
	ImpersonationEndedExpired ImpersonationEndReason = "expired"
	// ImpersonationEndedRevoked is the impersonated session being revoked or
	// the right to impersonate being withdrawn.
	ImpersonationEndedRevoked ImpersonationEndReason = "revoked"
	// ImpersonationEndedImpersonatorSessionEnded is the impersonator's own
	// parked session ending before they could return to it.
	ImpersonationEndedImpersonatorSessionEnded ImpersonationEndReason = "impersonator_session_ended"
	// ImpersonationEndedLost is an impersonation that could not be matched
	// back to the parked session or was already ended by another request.
	ImpersonationEndedLost ImpersonationEndReason = "lost"
	// ImpersonationEndedSignedOut is the browser signing out while
	// impersonating.
	ImpersonationEndedSignedOut ImpersonationEndReason = "signed_out"
	// ImpersonationEndedFailed is a start that failed before handing over
	// the browser (only logged; ImpersonationEnded is not dispatched).
	ImpersonationEndedFailed ImpersonationEndReason = "failed"
)

// reasonImpersonationEnded is the record of an impersonated session that
// ended, and of an impersonator's parked one that ended with it.
const reasonImpersonationEnded endReason = "impersonation_ended"

// returnsBack reports whether an impersonation that ends for reason goes
// back to the impersonator's session, when that's still good.
func returnsBack(reason ImpersonationEndReason) bool {
	return reason == ImpersonationEndedStopped || reason == ImpersonationEndedExpired || reason == ImpersonationEndedRevoked
}

// The statuses' messages, as the PHP package's lang/en/status.php has them.
const (
	impersonatingMessage        = "You can't do that while you're signed in as someone else."
	impersonationRefusedMessage = "You can't sign in as that user."
)

// parkedImpersonation is what going back takes, kept in the browser's
// session while it impersonates someone, as the PHP package's parked
// state.
type parkedImpersonation struct {
	// Impersonator and Type are the impersonator's ID and
	// connection:table, and Name theirs for people to read.
	Impersonator string  `json:"impersonator"`
	Type         string  `json:"type"`
	Name         *string `json:"name"`
	// Session is the record of their own session.
	Session string `json:"session"`
	// Handle is the impersonated session's.
	Handle string `json:"handle,omitempty"`
	// User and UserType are whom they're impersonating.
	User     string `json:"user"`
	UserType string `json:"user_type"`
	// Remembered is whether "remember me" may bring their session back.
	Remembered bool  `json:"remembered"`
	StartedAt  int64 `json:"started_at"`
	ExpiresAt  int64 `json:"expires_at"`
	// Password is a keyed hash of their password's hash when it started,
	// so a change since, made anywhere, keeps them from coming back.
	Password *string `json:"password"`
	// Parked is what their session proved, kept aside.
	Parked parkedProofs `json:"parked"`
	// Announced is whether its end was announced already, by a sign-out
	// the registry failed.
	Announced bool `json:"announced,omitempty"`
}

// parkedOf is what the request's session parked, if it's impersonating.
func parkedOf(r *web.Request) *parkedImpersonation {
	if !r.HasSession() {
		return nil
	}
	parked, ok := r.Session().Value[parkedImpersonation](impersonationKey)
	if !ok || parked.Session == "" {
		return nil
	}

	return &parked
}

// stillImpersonated reports whether the guard is still signed in as the
// user the request's impersonation parked the impersonator's session for.
func (k *Keyring[U]) stillImpersonated(r *web.Request, parked *parkedImpersonation) bool {
	user := auth.User[U](r)
	if user == nil {
		return false
	}
	signedIn := accountOf(k.config, user)

	return signedIn.sessionUserID() == parked.User && signedIn.sessionKind == parked.UserType
}

// AllowImpersonationWhen decides who may sign in as whom, as the PHP
// package's allowImpersonationWhen(), given the impersonator, then the
// user. Until it's given, nobody may. It's never asked about someone
// impersonating themselves, or a user Keyring doesn't let sign in: those
// are always refused. It's asked again on every request while the
// impersonation lasts, so decide from its two users alone, never from the
// request's signed-in user, who is the one being impersonated then. One
// that panics fails a start, a 500 starting nothing, as the PHP package's
// callback that throws; while an impersonation runs, it's reported and
// counts as a no, ending it.
func (k *Keyring[U]) AllowImpersonationWhen(allowed func(ctx context.Context, impersonator, user *U) bool) *Keyring[U] {
	k.impersonationGate = allowed

	return k
}

// AllowsImpersonation reports whether impersonator may sign in as user,
// for a button that only shows when they may, as the PHP package's
// allowsImpersonation(). Starting asks more: that the impersonator isn't
// impersonating already, is in a session Keyring keeps track of, and has
// what [Impersonation.Middleware] asks.
// A callback that panics is reported, and counts as a no.
func (k *Keyring[U]) AllowsImpersonation(r *web.Request, impersonator, user *U) bool {
	refusal, err := k.ImpersonationRefusal(r, impersonator, user)
	if err != nil {
		laravel.Report(r, err)

		return false
	}

	return refusal == ""
}

// ImpersonationRefusal is why impersonator may not sign in as user, or ""
// when they may, as the PHP package's Keyring::impersonationRefusal():
// [RefusalDisabled], [RefusalNoCallback], [RefusalSelf] or
// [RefusalNotAllowed], in that order. Like [Keyring.AllowsImpersonation],
// it doesn't ask what starting asks of the session too: that it isn't
// impersonating already ([RefusalImpersonating]), is one Keyring keeps
// track of ([RefusalUnregistered]), and has what
// [Impersonation.Middleware] asks. Keyring's own answer to a refused start
// never says why; this is for the application's own code, an admin page
// saying why the button is off, say. A callback that panics is the error,
// as the PHP package's callback that throws is thrown on.
func (k *Keyring[U]) ImpersonationRefusal(r *web.Request, impersonator, user *U) (refusal ImpersonationRefusal, err error) {
	switch {
	case !k.config.Features.Impersonation:
		return RefusalDisabled, nil
	case k.impersonationGate == nil:
		return RefusalNoCallback, nil
	case idOf(impersonator) == idOf(user):
		return RefusalSelf, nil
	case !k.allowsSignIn(r, user):
		return RefusalNotAllowed, nil
	}

	defer func() {
		if recovered := recover(); recovered != nil {
			refusal, err = "", fmt.Errorf("%w: %v", errImpersonationGatePanicked, recovered)
		}
	}()
	if !k.impersonationGate(r, impersonator, user) {
		return RefusalNotAllowed, nil
	}

	return "", nil
}

// errImpersonationGatePanicked is AllowImpersonationWhen's callback
// panicking.
var errImpersonationGatePanicked = errors.New("keyring: AllowImpersonationWhen panicked")

// RefuseWhileImpersonating refuses a request from a browser that's
// impersonating someone, as the PHP package's keyring.not-impersonating: a
// 403, with {status: impersonating, message} for JSON. Keyring puts it on
// every route that changes how the user signs in or proves who they are,
// and on starting another impersonation. Put it on the application's own
// routes that only the user should use, like deleting their account.
type RefuseWhileImpersonating struct{}

// Handle refuses the request while impersonating.
func (RefuseWhileImpersonating) Handle(r *web.Request, next web.Next) *web.Response {
	if parkedOf(r) != nil {
		return refuseImpersonating(r)
	}

	return next(r)
}

// refuseImpersonating is the answer to anything Keyring refuses while
// impersonating.
func refuseImpersonating(r *web.Request) *web.Response {
	if wantsJSON(r) {
		return web.JSON(struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		}{"impersonating", impersonatingMessage}).WithStatus(http.StatusForbidden)
	}

	return web.Fail(&web.Error{Status: http.StatusForbidden, Message: impersonatingMessage})
}

// ImpersonationRefusedError is a start Keyring refused, a 403, logged on
// the impersonator's account as impersonation_refused, as the PHP
// package's ImpersonationRefused. Reason says why (a Refusal constant, but
// for an ID nobody has, which is [RefusalNotAllowed]); the error's message,
// and its answer, are the same whatever the reason, so web.Fail(err) never
// tells the browser why.
type ImpersonationRefusedError struct {
	Reason ImpersonationRefusal
}

// Error is the message every refusal answers with.
func (e *ImpersonationRefusedError) Error() string {
	return impersonationRefusedMessage
}

// StatusCode is the refusal's 403.
func (e *ImpersonationRefusedError) StatusCode() int {
	return http.StatusForbidden
}

// Respond answers the refusal as Keyring's own route does: a 403 with
// {status: impersonation-refused, message} for JSON, or the 403 page
// saying the message.
func (e *ImpersonationRefusedError) Respond(r *web.Request) *web.Response {
	if wantsJSON(r) {
		return web.JSON(struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		}{"impersonation-refused", impersonationRefusedMessage}).WithStatus(http.StatusForbidden)
	}

	return web.Fail(&web.Error{Status: http.StatusForbidden, Message: impersonationRefusedMessage})
}

// impersonationRoutes adds starting and stopping, as the PHP package's
// routes: starting takes Impersonation.Middleware (bar a bearer request,
// see stepUpToStart), isn't offered to a browser that's impersonating
// already, draws on the forms' limit and takes the session lock; stopping
// is for anyone who is, POST or DELETE, under the session lock too.
func (k *Keyring[U]) impersonationRoutes(route *routing.Router) {
	if !k.config.Features.Impersonation {
		return
	}

	starting := []web.Middleware{RefuseWhileImpersonating{}, web.MiddlewareFunc(k.stepUpToStart), limitForms[U]{}, BlockSession{}}
	route.Post("/impersonate/{user}", k.startImpersonating).Middleware(starting...).Name("keyring.impersonation.store")
	route.Post("/impersonate", k.stopImpersonating).Middleware(BlockSession{}).Name("keyring.impersonation.destroy")
	route.Delete("/impersonate", k.stopImpersonating).Middleware(BlockSession{})
}

// startImpersonating answers POST /impersonate/{user}, as the PHP package's
// ImpersonationController::store(): sign in as the user with this ID, as
// Keyring's users find them. One nobody has, or that isn't an ID, is
// refused like one that may not be impersonated, so the answer doesn't say
// which IDs have an account; the log says which it was.
func (k *Keyring[U]) startImpersonating(r *web.Request) *web.Response {
	impersonator := auth.User[U](r)
	id := r.PathValue("user")

	var user *U
	if parsed, err := strconv.ParseInt(id, 10, 64); err == nil && parsed > 0 {
		found, err := k.findUser(r, parsed)
		if err != nil {
			return web.Fail(err)
		}
		user = found
	}

	var err error
	if user == nil {
		err = k.refuseImpersonation(r, k.impersonatorOr(r, impersonator), id, RefusalNotFound, RefusalNotAllowed)
	} else {
		err = k.startImpersonation(r, impersonator, user)
	}
	if refused, ok := errors.AsType[*ImpersonationRefusedError](err); ok {
		return refused.Respond(r)
	}
	if err != nil {
		return web.Fail(err)
	}

	return k.impersonationAnswer(r, "impersonation-started", k.impersonationURL(r, k.config.Impersonation.RedirectURL))
}

// impersonatorOr is whoever is impersonating, when someone is, else user:
// a refusal is logged on them rather than the user they're signed in as.
func (k *Keyring[U]) impersonatorOr(r *web.Request, user *U) *U {
	if parked := parkedOf(r); parked != nil {
		if impersonator, err := k.loadAs(r, parked.Impersonator, parked.Type); err == nil && impersonator != nil {
			return impersonator
		}
	}

	return user
}

// stopImpersonating answers POST and DELETE /impersonate, as the PHP
// package's ImpersonationController::destroy(): back to being whoever
// started it, or signed out when their own session has ended meanwhile.
// With nobody being impersonated, a second stop from a stale tab say,
// it's back already: a JSON client gets a 409 not-impersonating, and a
// page visit goes to Impersonation.ReturnURL.
func (k *Keyring[U]) stopImpersonating(r *web.Request) *web.Response {
	back := k.impersonationURL(r, k.config.Impersonation.ReturnURL)
	parked := parkedOf(r)
	if parked == nil {
		if wantsJSON(r) {
			return web.JSON(struct {
				Status   string `json:"status"`
				Message  string `json:"message"`
				Redirect string `json:"redirect"`
			}{"not-impersonating", statusMessages["not-impersonating"], back}).WithStatus(http.StatusConflict)
		}
		r.Session().Flash("status", "not-impersonating")

		return loadInFullOrRedirect(r, back)
	}

	intended := k.intendedURL(r)
	current, err := k.currentRecord(r)
	if err != nil {
		return web.Fail(err)
	}
	reason, err := k.endImpersonation(r, parked, current, auth.User[U](r), ImpersonationEndedStopped)
	if err != nil {
		return web.Fail(err)
	}
	if !returnsBack(reason) {
		return k.signedOutAnswer(r, intended)
	}

	return k.impersonationAnswer(r, "impersonation-ended", back)
}

// impersonationAnswer is a start's or a stop's answer, as the PHP
// package's ImpersonationController::answer(): the status, with nothing
// the browser stored for the other account left, and an Inertia visit
// loads the next page in full rather than swapping it into a page that
// was the other account's.
func (k *Keyring[U]) impersonationAnswer(r *web.Request, status, url string) *web.Response {
	if len(r.Header.Values("X-Inertia")) == 0 {
		return clearSiteStorage(statusAnswerTo(r, status, url))
	}
	r.Session().Flash("status", status)

	return clearSiteStorage(loadInFullOrRedirect(r, url))
}

// loadInFullOrRedirect sends the browser to url, an Inertia visit with a
// full page load. An Inertia visit is one with X-Inertia there at all,
// empty too, as wantsJSON reads it with PHP's hasHeader().
func loadInFullOrRedirect(r *web.Request, url string) *web.Response {
	res := web.Redirect(url)
	if len(r.Header.Values("X-Inertia")) > 0 {
		loadInFull(res)
	}

	return res
}

// impersonationURL is where starting or stopping goes: the URL set, or
// Home, as an absolute URL, as Laravel's url()->to() makes it.
func (k *Keyring[U]) impersonationURL(r *web.Request, configured string) string {
	if configured == "" {
		configured = k.config.Home
	}

	return urls.To(r, configured)
}

// impersonationEndedAnswer answers an impersonation the session middleware
// found over, as the PHP package's AuthenticateSession::endImpersonation():
// back in the impersonator's own session, the page they were on was the
// user's, so they're sent to Impersonation.ReturnURL with the
// impersonation-ended status, and a JSON client gets a 409 saying so. With
// nobody to go back to, the browser was signed out, and is answered as any
// session that ended, a page that also serves guests asked for again.
func (k *Keyring[U]) impersonationEndedAnswer(r *web.Request, reason ImpersonationEndReason, intended string) *web.Response {
	if !returnsBack(reason) {
		return k.signedOutAnswer(r, intended)
	}

	url := k.impersonationURL(r, k.config.Impersonation.ReturnURL)
	if wantsJSON(r) {
		return clearSiteStorage(web.JSON(struct {
			Status   string `json:"status"`
			Message  string `json:"message"`
			Redirect string `json:"redirect"`
		}{"impersonation-ended", statusMessages["impersonation-ended"], url}).WithStatus(http.StatusConflict))
	}
	r.Session().Flash("status", "impersonation-ended")

	return clearSiteStorage(loadInFullOrRedirect(r, url))
}

// currentRecord is the record the request's session is on, or nil.
func (k *Keyring[U]) currentRecord(r *web.Request) (*sessionRecord, error) {
	id := recordOf(r)
	if id == "" {
		return nil, nil
	}

	return findSession(r, id)
}

// loadAs is the account with this ID, as long as it's the
// connection:table named, as the PHP package's load(): another
// application's users can have the same IDs.
func (k *Keyring[U]) loadAs(ctx context.Context, id, kind string) (*U, error) {
	if kind != k.config.SessionUserType {
		return nil, nil
	}
	parsed, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, nil
	}

	return k.findUser(ctx, parsed)
}

// displayNameOf is a user's name for people to read, as the PHP package's
// nameOf(): their Name, a string or *string field, else what they sign in
// with (the field of Config.Username's column), or nil when the type has
// neither. Only a Name that's missing, or a nil *string, falls back: an
// empty one is kept, as the PHP package keeps an empty string. A type with
// neither, or with fields of other types, has no name, rather than a
// panic: it's read after the user's record is saved, and on every sessions
// list that shows the impersonated session.
func (k *Keyring[U]) displayNameOf(user *U) *string {
	if field, ok := reflect.TypeFor[U]().FieldByName("Name"); ok {
		if name := textAt(user, field.Index); name != nil {
			return name
		}
	}
	for _, field := range db.Fields(reflect.TypeFor[U]()) {
		if field.Column == k.config.Username {
			return textAt(user, field.Index)
		}
	}

	return nil
}

// textAt is the user's string or non-nil *string field at index, or nil
// for one that's nil, out of reach through a nil embedded pointer, or not
// text at all.
func textAt[U any](user *U, index []int) *string {
	value, err := reflect.ValueOf(user).Elem().FieldByIndexErr(index)
	if err != nil {
		return nil
	}
	switch {
	case value.Kind() == reflect.String:
		text := value.String()

		return &text
	case value.Kind() == reflect.Pointer && value.Type().Elem().Kind() == reflect.String && !value.IsNil():
		text := value.Elem().String()

		return &text
	}

	return nil
}

// impersonationPassword is a keyed hash of the user's password hash, as the
// Rust crate keeps it, so any change, a rehash too, is a change; nil
// without a password.
func impersonationPassword[U auth.Authenticatable](ctx context.Context, user *U) (*string, error) {
	password := passwordOf(user)
	if password == "" {
		return nil, nil
	}
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return nil, err
	}
	hashed, err := keyedHash(encrypter.Keys()[0], "impersonation-password", password)
	if err != nil {
		return nil, err
	}

	return &hashed, nil
}

// startImpersonation signs the browser in as user, on behalf of
// impersonator, who is signed in on it now, as the PHP package's
// Impersonation::start().
//
// The user's record is saved, and the start logged on both accounts,
// before the browser changes hands, so a registry or a security log that
// fails leaves the impersonator where they were: it never starts unlogged.
// Handing the browser over that fails leaves them where they were too,
// with the end logged after the start, as failed. A refusal is logged on
// the impersonator's account (whoever is impersonating, when someone is),
// as impersonation_refused, and returned as an [ImpersonationRefusedError].
func (k *Keyring[U]) startImpersonation(r *web.Request, impersonator, user *U) error {
	var refusal ImpersonationRefusal
	if parkedOf(r) != nil {
		refusal = RefusalImpersonating
	} else {
		var err error
		if refusal, err = k.ImpersonationRefusal(r, impersonator, user); err != nil {
			return err
		}
	}
	if refusal == "" && carriesBearer(r) {
		refusal = RefusalBearer
	}
	userID := strconv.FormatInt(idOf(user), 10)
	if refusal != "" {
		k.warnIfNotSetUp(r, refusal)

		return k.refuseImpersonation(r, k.impersonatorOr(r, impersonator), userID, refusal, "")
	}

	owner := accountOf(k.config, impersonator)
	target := accountOf(k.config, user)
	now := unixNow(r)
	ownID := recordOf(r)

	// What going back takes, all of it read before the user's record is
	// saved, so nothing that fails here leaves one behind.
	password, err := impersonationPassword(r, impersonator)
	if err != nil {
		return err
	}
	parked := parkedImpersonation{
		Impersonator: owner.sessionUserID(),
		Type:         owner.sessionKind,
		Name:         k.displayNameOf(impersonator),
		User:         target.sessionUserID(),
		UserType:     target.sessionKind,
		Remembered:   markedRemembered(r),
		StartedAt:    now,
		Password:     password,
		Parked:       pickProofs(r),
	}

	// Under the impersonator's lock, so of two starts from one session that
	// both got this far, the second sees the first's record.
	var own *sessionRecord
	var record string
	var expiresAt int64
	err = holding(r, owner, func(ctx context.Context, ended *[]endedRecord) error {
		// A start from a record an impersonation that hasn't ended already
		// parked: a copy of the session from before that start, or the
		// session a request sent alongside it wrote back. This one is
		// refused, and the other ends, as revoked and announced, so a later
		// start from here isn't refused for an impersonation nobody can
		// reach any more (the Rust crate's fix).
		if ownID != "" {
			parkedBy, err := endParkedBy(ctx, ownID, now, ended)
			if err != nil {
				return err
			}
			if parkedBy > 0 {
				refusal = RefusalImpersonating

				return nil
			}
		}

		// Coming back takes a record to come back to.
		if ownID != "" {
			found, err := findSession(ctx, ownID)
			if err != nil {
				return err
			}
			if found != nil && found.RevokedAt == nil && found.ReplacedBy == nil && found.ExpiresAt > now && found.belongsTo(owner) {
				own = found
			}
		}
		if own == nil {
			refusal = RefusalUnregistered

			return nil
		}

		// No later than a session could last either.
		expiresAt = min(now+seconds(k.config.Impersonation.Lifetime), now+seconds(k.config.Sessions.Absolute))
		record = newRecordID()

		return db.Table("keyring_sessions").Insert(ctx, db.Values{
			"id":                   record,
			"user_id":              target.sessionUserID(),
			"user_type":            target.sessionKind,
			"guard":                k.config.Guard,
			"device_id":            nil,
			"assurance":            0,
			"ip":                   nil,
			"user_agent":           nil,
			"authenticated_at":     now,
			"last_activity_at":     now,
			"expires_at":           expiresAt,
			"remembered":           false,
			"impersonator_id":      owner.sessionUserID(),
			"impersonator_type":    owner.sessionKind,
			"impersonator_session": ownID,
		})
	})
	if err != nil {
		return err
	}
	if refusal != "" {
		return k.refuseImpersonation(r, impersonator, userID, refusal, "")
	}

	handles, err := sessionHandles(r, record)
	if err != nil {
		withdrawRecord(r, record)

		return err
	}
	parked.Session, parked.Handle, parked.ExpiresAt = own.ID, handles[0], expiresAt

	// Logged here rather than by a listener, ahead of the application's:
	// one of those that fails can't leave it unlogged. A start that can't
	// be logged, or can't hand the browser over, takes its record back, as
	// nobody used the session, the browser put back as it was, and a start
	// already logged is logged as ended, so the log doesn't show it
	// running on.
	before := r.Session().All()
	logged := false
	handedOver := func() error {
		if err := k.logImpersonationStart(r, impersonator, user); err != nil {
			return err
		}
		logged = true

		if err := k.switchTo(r, user); err != nil {
			return err
		}
		if err := handingOver(r); err != nil {
			return err
		}
		putParked(r, parked)
		noteImpersonated(r, target)
		putRecord(r, record)
		r.Session().Forget(rememberedKey)
		// Ended if the session then can't be saved, as a sign in's is
		// (endUnsavedSignIns): the browser stays the impersonator's, and
		// the record would be left open for the impersonation's lifetime.
		noteSignInRecord(r, record)

		return nil
	}()
	if handedOver != nil {
		withdrawRecord(r, record)
		if logged {
			putBackSession(r, before)
			k.logImpersonationFailed(r, impersonator, user)
		}

		return handedOver
	}

	return event.Dispatch(r, ImpersonationStarted[U]{Impersonator: impersonator, User: user, Handle: handles[0]})
}

// handingOver runs in startImpersonation once the browser is the user's,
// before the impersonation is parked in it. Only the tests set it, to fail
// there.
var handingOver = func(context.Context) error { return nil }

// endParkedBy ends the open impersonated records that parked the record
// with this ID, as revoked, and returns how many it ended, as the Rust
// crate ends each with end(): they're noted in ended, to be announced once
// the owner's lock goes, so the impersonating browser's next request finds
// its record revoked, and goes back. They're found on the writer, as
// findSession reads: a replica a moment behind would miss the
// impersonation a first start from this session just parked.
func endParkedBy(ctx context.Context, id string, now int64, ended *[]endedRecord) (int, error) {
	ids, err := db.Table("keyring_sessions").Where("impersonator_session", "=", id).WhereNull("revoked_at").
		WhereNull("replaced_by").Where("expires_at", ">", now).Pluck[string](db.Writer(ctx), "id")
	if err != nil {
		return 0, err
	}

	count := 0
	for _, parkedBy := range ids {
		done, err := endOpen(ctx, parkedBy, reasonRevoked, now)
		if err != nil {
			return count, err
		}
		if done {
			*ended = append(*ended, endedRecord{id: parkedBy, reason: reasonRevoked, at: now})
			count++
		}
	}

	return count, nil
}

// withdrawRecord takes back a record nobody used, as the PHP package's
// withdraw(): revoked, and noted as announced, so nothing announces it,
// now or later. A failure is reported, not returned: it's for a failure
// that's being returned already.
func withdrawRecord(ctx context.Context, id string) {
	now := unixNow(ctx)
	_, err := db.Exec(ctx, "update keyring_sessions set revoked_at = ?, end_reason = ?, announced_at = ? where id = ? and revoked_at is null",
		now, string(reasonRevoked), now, id)
	if err != nil {
		laravel.Report(ctx, err)
	}
}

// putBackSession puts the browser back as it was before a start that
// failed handing it over, on the new session ID if it got one, as the PHP
// package's putBack(): what the session held before is put back, and
// anything the start added since is taken off. Not emptied first, so what
// the session had flashed for the next request stays flashed. Nothing of
// the impersonation is left parked.
func putBackSession(r *web.Request, before map[string]any) {
	for key := range r.Session().All() {
		if _, held := before[key]; !held && key != "_token" {
			r.Session().Forget(key)
		}
	}
	for key, value := range before {
		if key != "_token" {
			r.Session().Put(key, value)
		}
	}
	forgetParked(r)
	noteRequestRecord(r, recordOf(r))
}

// switchTo hands the browser to another user, on a new session ID, with
// nothing of what the session held for the last one: what it proved, the
// pending sign ins and confirms, Laravel's password confirmation, and
// where the intended redirect would send them, as the PHP package's
// switchTo(). The ID the browser sent is remembered as replaced first, so
// a request of its own sent alongside doesn't save the session back after
// it. Nobody's sign in is announced.
func (k *Keyring[U]) switchTo(r *web.Request, user *U) error {
	if err := checkIdentifier(user); err != nil {
		return err
	}
	replaceSession(r)
	r.Session().Forget("keyring", passwordConfirmedKey, "url.intended")

	return inOwnLogin(r, func() error { return auth.Login(r, user, false) })
}

// refuseImpersonation logs a refused start on the impersonator's account,
// and returns it as answered, or as reason when that's "": what's refused
// is answered the same however it was logged.
func (k *Keyring[U]) refuseImpersonation(r *web.Request, impersonator *U, id string, reason, answered ImpersonationRefusal) error {
	if len(id) > 64 {
		id = limited(id, 64)
	}
	k.RecordRefusal(r, Entry[U]{Type: "impersonation_refused", User: impersonator, Meta: Meta{{"reason", string(reason)}, {"user", id}}}, "", 0)
	if answered == "" {
		answered = reason
	}

	return &ImpersonationRefusedError{Reason: answered}
}

// warnIfNotSetUp tells the developer, in the application's log, that a
// refusal was for impersonation not being set up, which the answer
// doesn't say: a forgotten AllowImpersonationWhen looks like being turned
// down.
func (k *Keyring[U]) warnIfNotSetUp(ctx context.Context, refusal ImpersonationRefusal) {
	missing := ""
	switch refusal {
	case RefusalDisabled:
		missing = "Features.Impersonation is off"
	case RefusalNoCallback:
		missing = "Keyring.AllowImpersonationWhen was never called"
	default:
		return
	}

	slog.Default().WarnContext(ctx, "Keyring refused an impersonation because it isn't set up: "+missing+", so nobody may impersonate anyone. The answer is the same as for one that isn't allowed.")
}

// impersonationMeta is the two accounts an entry names.
func impersonationMeta[U any](impersonator, user *U) Meta {
	var impersonatorID, userID any
	if impersonator != nil {
		impersonatorID = strconv.FormatInt(idOf(impersonator), 10)
	}
	if user != nil {
		userID = strconv.FormatInt(idOf(user), 10)
	}

	return Meta{{"impersonator", impersonatorID}, {"user", userID}}
}

// logImpersonationStart logs the start on both accounts, each entry naming
// both: role says which of them the entry's account was. In the table,
// both are written or neither.
func (k *Keyring[U]) logImpersonationStart(r *web.Request, impersonator, user *U) error {
	meta := impersonationMeta(impersonator, user)

	return db.Transaction(r, func(ctx context.Context) error {
		if _, err := k.RecordOrFail(ctx, Entry[U]{Type: "impersonation_started", User: impersonator, Meta: append(meta, MetaField{"role", "impersonator"})}); err != nil {
			return err
		}
		_, err := k.RecordOrFail(ctx, Entry[U]{Type: "impersonation_started", User: user, Meta: append(meta, MetaField{"role", "impersonated"})})

		return err
	})
}

// logImpersonationFailed logs the end of a start that was logged but
// couldn't hand the browser over, on both accounts, as failed: the browser
// stayed the impersonator's. ImpersonationEnded doesn't fire, as
// ImpersonationStarted never did.
func (k *Keyring[U]) logImpersonationFailed(r *web.Request, impersonator, user *U) {
	meta := append(impersonationMeta(impersonator, user), MetaField{"reason", string(ImpersonationEndedFailed)}, MetaField{"returned", true})
	k.Record(r, Entry[U]{Type: "impersonation_ended", User: impersonator, Meta: append(meta, MetaField{"role", "impersonator"})})
	k.Record(r, Entry[U]{Type: "impersonation_ended", User: user, Meta: append(meta, MetaField{"role", "impersonated"})})
}

// loggedImpersonationEnd logs an impersonation's end on both accounts, as
// it started, but for one that can no longer be loaded: then on the
// other's alone.
func (k *Keyring[U]) loggedImpersonationEnd(ctx context.Context, e ImpersonationEnded[U]) error {
	meta := append(impersonationMeta(e.Impersonator, e.User), MetaField{"reason", string(e.Reason)}, MetaField{"returned", e.Returned})
	if e.Impersonator != nil {
		k.Record(ctx, Entry[U]{Type: "impersonation_ended", User: e.Impersonator, Meta: append(meta, MetaField{"role", "impersonator"})})
	}
	if e.User != nil {
		k.Record(ctx, Entry[U]{Type: "impersonation_ended", User: e.User, Meta: append(meta, MetaField{"role", "impersonated"})})
	}

	return nil
}

// returning is the impersonator and the record of their own session, for
// going back.
type returning[U any] struct {
	impersonator *U
	own          sessionRecord
}

// endImpersonation ends the impersonation for a reason, and says what it
// ended for, as the PHP package's Impersonation::end(). The impersonated
// session ends whatever happens. For a reason that goes back, the browser
// goes back to the impersonator's session, on a new session ID and record,
// as long as that session and the impersonator are still good, at AAL1 at
// most. Otherwise, or for a reason that doesn't, the browser is signed out
// and the impersonator's session ends too, as does one that signed in
// above AAL1 under Sessions.EndOnLapse.
//
// Only the impersonation this browser started goes back: the guard still
// signed in as the user it parked the impersonator's session for, and the
// session still on the impersonated record that parked it, or on none.
// Anything else signs out, as lost. user is who the guard holds, nil when
// it let them go: then, with the user still there and the session still on
// the impersonated record that parked the impersonator's, it's still this
// browser's impersonation (auth.Session signs a session out once the
// user's password changes, where the PHP package's revocation ends it),
// and it goes back.
//
// Only one request ends an impersonation, however many of the browser's
// find it over at once: the one that claims its end. The rest are signed
// out quietly, as lost, with nothing announced, logged or moved.
func (k *Keyring[U]) endImpersonation(r *web.Request, parked *parkedImpersonation, current *sessionRecord, user *U, reason ImpersonationEndReason) (ImpersonationEndReason, error) {
	var target *U
	var err error
	switch {
	case parked != nil:
		target, err = k.loadAs(r, parked.User, parked.UserType)
	case current != nil:
		target, err = k.loadAs(r, current.UserID, current.UserType)
	}
	if err != nil {
		return reason, err
	}
	if user == nil && parked != nil && target != nil && current != nil && current.ImpersonatorSession != nil &&
		*current.ImpersonatorSession == parked.Session && current.belongsTo(accountOf(k.config, target)) {
		user = target
	}

	var impersonated *sessionRecord
	if current != nil && current.ImpersonatorID != nil {
		impersonated = current
	}
	var impersonator *U
	switch {
	case parked != nil:
		impersonator, err = k.loadAs(r, parked.Impersonator, parked.Type)
	case impersonated != nil && impersonated.ImpersonatorType != nil:
		impersonator, err = k.loadAs(r, *impersonated.ImpersonatorID, *impersonated.ImpersonatorType)
	}
	if err != nil {
		return reason, err
	}

	own, handle := "", ""
	if parked != nil {
		own, handle = parked.Session, parked.Handle
	} else if impersonated != nil {
		if impersonated.ImpersonatorSession != nil {
			own = *impersonated.ImpersonatorSession
		}
		handles, err := sessionHandles(r, impersonated.origin())
		if err != nil {
			return reason, err
		}
		handle = handles[0]
	}

	ours := false
	if parked != nil && user != nil {
		account := accountOf(k.config, user)
		ours = account.sessionUserID() == parked.User && account.sessionKind == parked.UserType &&
			(current == nil || current.ImpersonatorSession != nil && *current.ImpersonatorSession == parked.Session && current.belongsTo(account))
	}

	var back *returning[U]
	if ours && returnsBack(reason) {
		if back, err = k.returnable(r, parked, impersonator); err != nil {
			return reason, err
		}
	}
	if back == nil && returnsBack(reason) {
		reason = ImpersonationEndedLost
		if ours {
			reason = ImpersonationEndedImpersonatorSessionEnded
		}
	}
	if back != nil && parked.Parked.touched(k.config, unixNow(r)).loweredToAAL1().lapse(k.config, unixNow(r)) != "" {
		back, reason = nil, ImpersonationEndedImpersonatorSessionEnded
	}
	// A sign out signs the browser out, whatever ended the impersonation on
	// its way: it never goes back.
	signingOut := k.signsOut(r)
	if back != nil && signingOut {
		back, reason = nil, ImpersonationEndedSignedOut
	}

	now := unixNow(r)
	if current != nil {
		if _, err := endSession(r, current.ID, reasonImpersonationEnded, now); err != nil {
			return reason, err
		}
	}

	expiresAt := now
	if parked != nil {
		expiresAt = parked.ExpiresAt
	} else if current != nil {
		expiresAt = current.ExpiresAt
	}

	// Another request ended it first. This request's copy of the session
	// is a stale one, so it's emptied, to be signed out rather than end it
	// again, and nothing else is touched, "remember me" cookies included.
	// When the other request claimed it just now, its answer may still be
	// on its way, and hands the browser the session it goes on with, so
	// this one's is neither saved nor sent back: it may reach the browser
	// after the other's, and its new session cookie would sign the browser
	// out. Its old ID was destroyed, so the browser holding it on until the
	// other answer arrives leads nowhere. A copy sent later gets the new,
	// empty session, so a browser that never got the other answer isn't
	// left on one that keeps ending.
	if !claimImpersonationEnd(r, handle, expiresAt) {
		r.Session().Invalidate()
		noteImpersonationSettled(r)
		// That one may have gone back. A sign out still signs out: the
		// session it went back to ends too.
		if signingOut && own != "" {
			if err := k.endWhereItWent(r, own, impersonator); err != nil {
				return ImpersonationEndedLost, err
			}
		}
		if !signingOut && impersonationEndClaimedJustNow(r, handle) {
			noteImpersonationLeft(r)
		}

		return ImpersonationEndedLost, nil
	}

	// Nobody is going back to it, so it ends with the browser. A registry
	// that fails leaves the end for the next request to claim.
	if back == nil && own != "" {
		if err := k.endParked(r, own, impersonator); err != nil {
			unclaimImpersonationEnd(r, handle)

			return reason, err
		}
	}

	forgetParked(r)
	noteImpersonationSettled(r)
	if target != nil {
		noteImpersonated(r, accountOf(k.config, target))
	}

	// It has ended by now, whatever happens next, so it's announced, and
	// logged, even when signing out or going back fails. Once only: a
	// sign-out the registry failed announced it.
	announce := (impersonator != nil || target != nil) && (parked == nil || !parked.Announced)
	returned := false
	var outcome error
	if back != nil {
		outcome = k.goBack(r, back, parked)
		returned = outcome == nil
	} else {
		outcome = k.signOutImpersonatingBrowser(r, reasonImpersonationEnded)
	}

	if announce {
		outcome = errors.Join(outcome, event.Dispatch(r, ImpersonationEnded[U]{Impersonator: impersonator, User: target, Reason: reason, Returned: returned, Handle: handle}))
	}

	return reason, outcome
}

// goBack goes back to the impersonator's own session: on a new session ID,
// with what it proved put back at AAL1 at most and none of it fresh, and
// on a new record, so a copy of the session from while impersonating
// finds the one it parked ended. The browser's "remember me" moves with
// it, the guard's cookie too: auth.Session takes it back when the user's
// password changed since the impersonation started, and auth.Login, which
// comes back without "remember me", doesn't give it again. A failure ends
// the impersonator's session too and signs the browser out, rather than
// leaving it signed in on a record a copy could come back to.
func (k *Keyring[U]) goBack(r *web.Request, back *returning[U], parked *parkedImpersonation) error {
	wentBack := func() error {
		if err := k.switchTo(r, back.impersonator); err != nil {
			return err
		}
		if err := goingBack(r); err != nil {
			return err
		}

		// What it proved, at AAL1 at most and none of it fresh: a page of
		// the user's could have stopped the impersonation. The level it's
		// back at goes by the session's own clocks, as SessionAssurance's
		// level(): one that lapsed meanwhile isn't rebuilt from what's kept.
		now := unixNow(r)
		restored := parked.Parked.touched(k.config, now).neverRecent().loweredToAAL1()
		restored.putInto(r)
		level := proved{all: restored.verifications(), lapsed: restored.Lapsed, now: now, cfg: k.config}.level(0)

		putRecord(r, back.own.ID)
		if parked.Remembered {
			r.Session().Put(rememberedKey, true)
			if err := keepGuardsCookie(r, back.own.ExpiresAt-now); err != nil {
				return err
			}
		} else {
			r.Session().Forget(rememberedKey)
		}

		// A copy of the session from while impersonating would lead back
		// here again with what was parked, so the record moves, as on a
		// confirm, and the copy's parked record has ended. The new record
		// has the level the session came back at, for the sessions list.
		if err := k.rotateSession(r, back.impersonator); err != nil {
			return err
		}
		_, err := db.Exec(r, "update keyring_sessions set assurance = ? where id = ?", level, recordOf(r))

		return err
	}()
	if wentBack != nil {
		if err := k.endParked(r, back.own.ID, back.impersonator); err != nil {
			laravel.Report(r, err)
		}
		if err := k.signOutImpersonatingBrowser(r, reasonImpersonationEnded); err != nil {
			laravel.Report(r, err)
		}
	}

	return wentBack
}

// goingBack runs in goBack once the browser is the impersonator's again,
// before what it proved is put back. Only the tests set it, to fail there.
var goingBack = func(context.Context) error { return nil }

// signOutImpersonatingBrowser signs the browser out of the impersonation,
// and only this browser, as the PHP package's SignIn::out() with
// onlyThisBrowser: its record ends for reason, auth.LogoutCurrentDevice
// clears the guard, empties the session on a new ID and takes back the
// guard's remember cookie, and Keyring takes back its own remember cookie,
// and the guard's that a go-back that failed had kept (unkeepGuardsCookie).
// Nobody's remember token changes: the user's isn't the browser's, and the
// impersonator didn't sign out.
func (k *Keyring[U]) signOutImpersonatingBrowser(r *web.Request, reason endReason) error {
	replaceSession(r)

	var ended error
	if id := recordOf(r); id != "" {
		_, ended = endSession(r, id, reason, unixNow(r))
	}
	// Going back may have kept the guard's cookie before it failed.
	unkeepGuardsCookie(r)
	loggedOut := logOutCurrentDevice(r)
	if loggedOut != nil {
		r.Session().Invalidate()
	}
	noteRequestRecord(r, "")
	noteRequestParked(r, nil)

	return errors.Join(ended, loggedOut, k.forgetRemembered(r))
}

// returnable is the impersonator and their session, when the browser can
// go back to it: the record is still good and theirs, they may still sign
// in, with no password change they're held for, their password is the one
// they had when it started, and, under Sessions.EndOnLapse, the level it
// signed in at hasn't lapsed.
func (k *Keyring[U]) returnable(r *web.Request, parked *parkedImpersonation, impersonator *U) (*returning[U], error) {
	if impersonator == nil {
		return nil, nil
	}
	own, err := findSession(r, parked.Session)
	if err != nil || own == nil {
		return nil, err
	}

	now := unixNow(r)
	owner := accountOf(k.config, impersonator)
	if own.RevokedAt != nil || own.ReplacedBy != nil || own.ExpiresAt <= now || own.idledOut(now, idleOf(k.config)) || !own.belongsTo(owner) || !k.allowsSignIn(r, impersonator) {
		return nil, nil
	}
	held, err := k.RequiresPasswordChange(r, impersonator)
	if err != nil || held {
		return nil, err
	}
	password, err := impersonationPassword(r, impersonator)
	if err != nil {
		return nil, err
	}
	if (password == nil) != (parked.Password == nil) || password != nil && *password != *parked.Password {
		return nil, nil
	}
	if parked.Parked.touched(k.config, now).lapse(k.config, now) != "" {
		return nil, nil
	}

	return &returning[U]{impersonator: impersonator, own: *own}, nil
}

// endParked ends the impersonator's parked session, where it is now, as
// the PHP package's endParked(). A record that moved on without being
// revoked was carried on by "remember me": the impersonator's cookies were
// used in another browser while this one impersonated. That's a cookie
// used twice, so the session ends where it moved to, and the reuse is
// said. Otherwise the record itself ends. One that moved and was revoked, a
// confirm on a copy of the session say, is left as it is.
//
// Decided under the owner's lock and holding the user's row, as the PHP
// package's Sessions::endOrReportReuse() and endLatest do, so a resume on
// the PHP side, which takes the row alone, can't land between looking and
// ending: it lands first and is followed, or waits and finds the record
// ended. The record only ends while it hasn't moved, so a resume that
// landed anyway is followed too.
func (k *Keyring[U]) endParked(r *web.Request, id string, impersonator *U) error {
	now := unixNow(r)
	if impersonator == nil {
		_, err := endSession(r, id, reasonImpersonationEnded, now)

		return err
	}

	owner := accountOf(k.config, impersonator)
	var carriedOn *sessionRecord
	err := holding(r, owner, func(ctx context.Context, ended *[]endedRecord) error {
		return holdingUserRow(ctx, owner, ended, func(ctx context.Context) error {
			carriedOn = nil
			record, err := findSession(ctx, id)
			if err != nil || record == nil {
				return err
			}
			endingParked(ctx)
			for range 2 {
				if record.ReplacedBy != nil && record.RevokedAt == nil && record.belongsTo(owner) {
					carriedOn = record

					return nil
				}
				if record.ReplacedBy != nil || record.RevokedAt != nil {
					return nil
				}
				done, err := endOpen(ctx, id, reasonImpersonationEnded, now)
				if err != nil {
					return err
				}
				if done {
					*ended = append(*ended, endedRecord{id: id, reason: reasonImpersonationEnded, at: now})

					return nil
				}
				// It moved or ended since it was found: looked at again.
				if record, err = findSession(ctx, id); err != nil || record == nil {
					return err
				}
			}

			return nil
		})
	})
	if err != nil || carriedOn == nil {
		return err
	}

	// Outside the lock, which saying the reuse takes again to follow it.
	said, err := reused(r, owner, *carriedOn, idleOf(k.config), now)
	if err != nil || said == nil {
		return err
	}
	handles, err := sessionHandles(r, said.origin())
	if err != nil {
		return err
	}

	return event.Dispatch(r, RememberMeReused[U]{User: impersonator, Handle: handles[0], Handles: handles, DeviceID: said.DeviceID, UserAgent: said.UserAgent})
}

// endingParked runs in endParked between finding the parked record and
// ending it. Only the tests set it.
var endingParked = func(context.Context) {}

// impersonationSignedOut is the browser being signed out while it
// impersonates, as the PHP package's signedOut(): Keyring's own sign out,
// or the application's auth.Logout. The impersonator's parked session
// ends with it, as nobody can come back to it now, and ImpersonationEnded
// fires, once. When the parked session can't be ended, the impersonator's
// remember token is changed instead, as the browser's cookies are theirs,
// and the failure is returned.
func (k *Keyring[U]) impersonationSignedOut(r *web.Request, parked *parkedImpersonation) error {
	impersonator, err := k.loadAs(r, parked.Impersonator, parked.Type)
	if err != nil {
		return err
	}
	user, err := k.loadAs(r, parked.User, parked.UserType)
	if err != nil {
		return err
	}
	if user != nil {
		noteImpersonated(r, accountOf(k.config, user))
	}
	if _, announced := impersonationNoted(r); announced {
		parked.Announced = true
	}
	announce := !parked.Announced && (impersonator != nil || user != nil)
	ended := ImpersonationEnded[U]{Impersonator: impersonator, User: user, Reason: ImpersonationEndedSignedOut, Handle: parked.Handle}

	if err := k.endParked(r, parked.Session, impersonator); err != nil {
		if impersonator != nil {
			if cycled := k.cycleRememberToken(r, impersonator); cycled != nil {
				laravel.Report(r, cycled)
			}
		}
		if announce {
			parked.Announced = true
			if r.Session().Has(impersonationKey) {
				putParked(r, *parked)
			}
			noteImpersonationAnnounced(r)
			err = errors.Join(err, event.Dispatch(r, ended))
		}

		return err
	}

	forgetParked(r)
	noteImpersonationSettled(r)

	if !announce {
		return nil
	}

	// Whoever else finds it over, a stale copy of the session say, leaves it
	// to this one: it's announced once, not again as lost.
	if claimImpersonationEnd(r, parked.Handle, parked.ExpiresAt) {
		return event.Dispatch(r, ended)
	}

	// Another request ended it first, a stop say, and may have gone back.
	// The browser may keep that one's session cookie, so the session it
	// went back to ends too: a sign out signs out.
	return k.endWhereItWent(r, parked.Session, impersonator)
}

// impersonationEnding is why the impersonation this request is part of has
// to end now, or "", as the PHP package's ending(). Asked by the session
// middleware on every request, in place of its own checks. Who may
// impersonate whom is asked again each time, so an impersonator who loses
// the right, or a user the application protects since, ends it on the next
// request.
func (k *Keyring[U]) impersonationEnding(r *web.Request, parked *parkedImpersonation, record *sessionRecord, user *U) (ImpersonationEndReason, error) {
	idle := idleOf(k.config)
	now := unixNow(r)
	if parked == nil || record == nil || record.ImpersonatorSession == nil || *record.ImpersonatorSession != parked.Session ||
		!record.belongsTo(accountOf(k.config, user)) || record.ReplacedBy != nil || record.RevokedAt != nil && !record.timedOut(idle) ||
		!k.allowsSignIn(r, user) {
		return ImpersonationEndedRevoked, nil
	}

	impersonator, err := k.loadAs(r, parked.Impersonator, parked.Type)
	if err != nil {
		return "", err
	}
	if impersonator != nil {
		// A callback that panics counts as a no, as the PHP package
		// rescues it here.
		refusal, err := k.ImpersonationRefusal(r, impersonator, user)
		if err != nil {
			laravel.Report(r, err)
		}
		if refusal != "" || err != nil {
			return ImpersonationEndedRevoked, nil
		}
	}
	if now >= parked.ExpiresAt || record.RevokedAt != nil || record.ExpiresAt <= now || record.idledOut(now, idle) {
		return ImpersonationEndedExpired, nil
	}
	back, err := k.returnable(r, parked, impersonator)
	if err != nil {
		return "", err
	}
	if back == nil {
		return ImpersonationEndedImpersonatorSessionEnded, nil
	}

	return "", nil
}

// touchImpersonation notes activity on the impersonated session and on
// the impersonator's, so the one they'll come back to doesn't idle out
// while they're busy, nor what it proved: the impersonator is using the
// browser all along. The records at most once a minute, as for any
// session; what it proved on every request, lapsing a level whose idle
// limit passed since the last.
func (k *Keyring[U]) touchImpersonation(r *web.Request, record *sessionRecord, parked *parkedImpersonation) error {
	now := unixNow(r)
	if now-record.LastActivityAt >= 60 {
		if err := touchSession(r, record.ID, now); err != nil {
			return err
		}
		if err := touchSession(r, parked.Session, now); err != nil {
			return err
		}
	}

	parked.Parked = parked.Parked.touched(k.config, now)
	putParked(r, *parked)

	return nil
}

// impersonating carries the impersonation on, or ends it, as the PHP
// package's AuthenticateSession::impersonating(): once it has run for
// Impersonation.Lifetime, its session was ended, the impersonator's own
// one has, or the impersonator may no longer impersonate the user. Nothing
// here counts as the user's own activity, and the request risk signals
// don't run: the request is the impersonator's.
func (k *Keyring[U]) impersonating(r *web.Request, next web.Next, user *U, parked *parkedImpersonation, current *sessionRecord) *web.Response {
	noteImpersonated(r, accountOf(k.config, user))
	intended := k.intendedURL(r)

	reason, err := k.impersonationEnding(r, parked, current, user)
	if err != nil {
		return web.Fail(err)
	}
	if reason != "" {
		reason, err = k.endImpersonation(r, parked, current, user, reason)
		if err != nil {
			return web.Fail(err)
		}

		return k.impersonationEndedAnswer(r, reason, intended)
	}

	touchAssurance(r, k.config)
	if err := k.touchImpersonation(r, current, parked); err != nil {
		return web.Fail(err)
	}

	return k.carryOn(r, next)
}

// claimImpersonationEnd claims the end of the impersonation with this
// handle for this request, and reports whether it's this one's: only the
// first request to ask is given it, as the PHP package's claim(). Kept in
// the cache for as long as the impersonation had left and a session lasts
// after that. A cache that fails, or an impersonation with no handle,
// counts as this one's: a second entry in the log does less harm than
// none.
func claimImpersonationEnd(r *web.Request, handle string, expiresAt int64) bool {
	if handle == "" {
		return true
	}
	key, err := impersonationEndKey(r, handle)
	if err != nil {
		return true
	}
	lasts := max(0, expiresAt-unixNow(r)) + int64(config.From(r).Session.Lifetime/time.Second) + 60
	claimed, err := cache.Add(r, key, unixNow(r), time.Duration(lasts)*time.Second)
	if err != nil {
		laravel.Report(r, err)

		return true
	}

	return claimed
}

// impersonationEndClaimedJustNow reports whether the end of the
// impersonation with this handle was claimed no more than a few seconds
// (replacedSentWithin) before this request started, so the request that
// claimed it may still be on its way to the browser, and Keyring's watch
// on the session (which notes when the request started) will keep this
// one's cookies off its answer, as the PHP package's claimedJustNow(). A
// claim time ahead of the clock by more than a second, or anything but a
// time, counts as no answer.
func impersonationEndClaimedJustNow(r *web.Request, handle string) bool {
	o := overlapOf(r)
	if o == nil {
		return false
	}
	o.mu.Lock()
	started := o.started
	o.mu.Unlock()
	key, err := impersonationEndKey(r, handle)
	if err != nil {
		return false
	}
	at, found, err := cache.Get[int64](r, key)

	return err == nil && found && at <= unixNow(r)+1 && started < at+replacedSentWithin
}

// endWhereItWent ends the session the impersonator's parked one has become
// by now, where another request went back to it, for a sign out that lost
// the end to that request, as the PHP package's endWhereItWent(): the
// browser may keep that one's session cookie. Under the impersonator's
// lock, so a move still on its way lands first and is followed, or finds
// its record ended.
func (k *Keyring[U]) endWhereItWent(r *web.Request, own string, impersonator *U) error {
	now := unixNow(r)
	if impersonator != nil {
		_, err := endLatest(r, accountOf(k.config, impersonator), own, reasonLoggedOut, now)

		return err
	}
	latest, err := latestRecord(r, own)
	if err != nil || latest == nil {
		return err
	}
	_, err = endSession(r, latest.ID, reasonLoggedOut, now)

	return err
}

// unclaimImpersonationEnd gives up a claim this request couldn't see
// through, so the next request that finds the impersonation over ends it.
func unclaimImpersonationEnd(r *web.Request, handle string) {
	if handle == "" {
		return
	}
	if key, err := impersonationEndKey(r, handle); err == nil {
		_ = cache.Forget(r, key)
	}
}

// impersonationEndKey is the cache key an impersonation's end is claimed
// under, as the PHP package's claimKey().
func impersonationEndKey(ctx context.Context, handle string) (string, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return "", err
	}
	hashed, err := keyedHash(encrypter.Keys()[0], "impersonation-ends", handle)
	if err != nil {
		return "", err
	}

	return "keyring:impersonation-ended:" + hashed, nil
}

// describeImpersonator is who is in an impersonated session, as the user's
// sessions list shows them: by name only. Nil for one nobody else is in,
// or whose impersonator is gone.
func (k *Keyring[U]) describeImpersonator(ctx context.Context, record sessionRecord) (*SessionImpersonator, error) {
	if record.ImpersonatorID == nil || record.ImpersonatorType == nil {
		return nil, nil
	}
	impersonator, err := k.loadAs(ctx, *record.ImpersonatorID, *record.ImpersonatorType)
	if err != nil || impersonator == nil {
		return nil, err
	}

	return &SessionImpersonator{Name: k.displayNameOf(impersonator)}, nil
}

// Impersonating reports whether the request's browser is impersonating
// someone, as the PHP package's Keyring::impersonating().
func (k *Keyring[U]) Impersonating(r *web.Request) bool {
	return parkedOf(r) != nil
}

// Impersonator is who is impersonating the signed-in user, or nil when
// nobody is (or their account can't be loaded), as the PHP package's
// Keyring::impersonator(). [Keyring.Impersonation] names them without a
// query.
func (k *Keyring[U]) Impersonator(r *web.Request) (*U, error) {
	parked := parkedOf(r)
	if parked == nil {
		return nil, nil
	}

	return k.loadAs(r, parked.Impersonator, parked.Type)
}

// ImpersonationBanner is what a page shows while someone is impersonating
// the user, as the PHP package's Keyring::impersonation(): who, since when,
// until when, and where to stop (POST or DELETE there).
type ImpersonationBanner struct {
	Impersonator struct {
		ID   string  `json:"id"`
		Name *string `json:"name"`
	} `json:"impersonator"`
	StartedAt string  `json:"startedAt"`
	ExpiresAt string  `json:"expiresAt"`
	StopURL   *string `json:"stopUrl"`
}

// Impersonation is the impersonation for a page to show, as in a banner
// with a way to stop, or nil when nobody is being impersonated. It's read
// from the session, so asking costs no query.
func (k *Keyring[U]) Impersonation(r *web.Request) *ImpersonationBanner {
	parked := parkedOf(r)
	if parked == nil {
		return nil
	}

	banner := &ImpersonationBanner{StartedAt: iso8601(parked.StartedAt), ExpiresAt: iso8601(parked.ExpiresAt)}
	banner.Impersonator.ID, banner.Impersonator.Name = parked.Impersonator, parked.Name
	if stop, err := urls.Route(r, "keyring.impersonation.destroy"); err == nil {
		banner.StopURL = &stop
	}

	return banner
}

// StopImpersonating stops impersonating, for a route of the application's
// own, as the PHP package's Keyring::stopImpersonating(): back to the
// impersonator's own session on a new session ID, whom it returns, or nil
// when that session had ended and the browser was signed out instead (via
// auth.LogoutCurrentDevice, leaving auth.User returning nil for the rest of
// the request without touching anyone's remember token). Check
// [Keyring.Impersonating] first: with nobody being impersonated it's an
// error.
//
// One case leaves the guard as it was: another request ended the
// impersonation first. This request's session is emptied and nothing else
// is touched, cookies included, and Laravel for Go has no way to make the
// guard forget a user without taking back its remember cookie, so
// auth.User still returns the impersonated user for the rest of the
// request. It returns nil all the same, so answer at once on nil, with a
// redirect say, rather than carry on as whoever auth.User returns.
func (k *Keyring[U]) StopImpersonating(r *web.Request) (*U, error) {
	parked := parkedOf(r)
	if parked == nil {
		return nil, errNotImpersonating
	}
	current, err := k.currentRecord(r)
	if err != nil {
		return nil, err
	}
	reason, err := k.endImpersonation(r, parked, current, auth.User[U](r), ImpersonationEndedStopped)
	if err != nil || !returnsBack(reason) {
		return nil, err
	}

	return auth.User[U](r), nil
}

// errNotImpersonating is StopImpersonating's error with nobody being
// impersonated, as the PHP package's LogicException.
var errNotImpersonating = errors.New("keyring: nobody is being impersonated in this session")

// Impersonate signs the browser in as user, on behalf of whoever is
// signed in on it, for a route of the application's own, as the PHP
// package's Keyring::impersonate(): Keyring's POST /impersonate/{user}
// does the same. It asks what Impersonation.Middleware asks first, and
// returns that answer (a 423 to confirm, or enroll-first) when the
// session falls short, starting nothing. A bearer request isn't asked:
// it's refused as [RefusalBearer] straight away, as on Keyring's route.
// A refusal is an [ImpersonationRefusedError], logged on the
// impersonator's account. Put it on a POST in the web group, with
// [BlockSession] and [RefuseWhileImpersonating] before it, and answer
// with Clear-Site-Data: "storage" as Keyring's route does.
func (k *Keyring[U]) Impersonate(r *web.Request, user *U) (*web.Response, error) {
	impersonator := auth.User[U](r)
	if impersonator == nil {
		return nil, auth.ErrUnauthenticated
	}

	started := false
	var startErr error
	final := func(r *web.Request) *web.Response {
		started = true
		startErr = k.startImpersonation(r, impersonator, user)

		return nil
	}
	// A second start while impersonating goes on to be refused, and
	// logged, as impersonating: a step-up would refuse it unlogged.
	var res *web.Response
	if parkedOf(r) == nil {
		res = k.stepUpToStart(r, final)
	} else {
		res = final(r)
	}
	if !started {
		return res, nil
	}

	return nil, startErr
}

// stepUpToStart runs next behind Impersonation.Middleware, what starting
// asks of the impersonator's session, swapping RequireAssurance for
// requireCountedAssurance so AAL2+ must be reached with what the
// impersonator's account counts on, as the PHP package's
// StepUpToImpersonate. A bearer request skips it, as starting refuses it
// whatever the session proved ([RefusalBearer]): the client is told so,
// rather than asked to confirm first and refused after.
func (k *Keyring[U]) stepUpToStart(r *web.Request, next web.Next) *web.Response {
	if carriesBearer(r) {
		return next(r)
	}
	handler := next
	for i := len(k.config.Impersonation.Middleware) - 1; i >= 0; i-- {
		m := k.config.Impersonation.Middleware[i]
		switch typed := m.(type) {
		case RequireAssurance[U]:
			m = requireCountedAssurance[U]{typed}
		case *RequireAssurance[U]:
			if typed != nil {
				m = requireCountedAssurance[U]{*typed}
			}
		}
		inner := handler
		handler = func(r *web.Request) *web.Response { return m.Handle(r, inner) }
	}

	return handler(r)
}

// signsOut is whether the request signs the browser out: the route named
// "logout" (Keyring's POST /logout, or the application's own with Keyring's
// routes off), or a route of the application's own in
// Impersonation.SignOutRoutes, on any method but GET, HEAD or OPTIONS, in
// any case, so a page load never signs out, nor a link from another site.
func (k *Keyring[U]) signsOut(r *web.Request) bool {
	switch strings.ToUpper(r.Method) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	if r.RouteIs("logout") {
		return true
	}

	return len(k.config.Impersonation.SignOutRoutes) > 0 && r.RouteIs(k.config.Impersonation.SignOutRoutes...)
}
