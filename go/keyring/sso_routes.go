package keyring

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/urls"
	"go.laravel.com/web"
)

// Single sign-on's routes, as the PHP package's SingleSignOnController:
// sending a guest to a provider to sign in (GET /auth/{provider}/redirect),
// sending a signed-in user back to the provider of a link the confirm page
// offers (GET /confirm/sso/redirect), and the callback the provider sends
// them back to (GET /auth/{provider}/callback). One callback per provider
// serves signing in, linking and confirming alike, so the provider has one
// redirect URI to register. What the callback is for is in the request it
// was started with, kept in the session, and that decides who may finish
// it: a guest signs in, through the same pipeline as the login form, the
// user who started a link finishes it, with what Keyring's routes for
// adding a sign-in method ask, and the user who started a confirm finishes
// it through the pipeline the confirm page's own factors go through.

// ssoProviderPattern is what a provider's name in the routes may be.
var ssoProviderPattern = routing.Matches(`[A-Za-z0-9_-]+`)

// ssoGuestRoutes are the routes for guests, in the guest group.
func (k *Keyring[U]) ssoGuestRoutes(route *routing.Router) {
	if !k.config.ssoRoutes() {
		return
	}
	route.Get("/auth/{provider}/redirect", k.ssoRedirect).
		Where("provider", ssoProviderPattern).
		Middleware(limitLoginOptions[U]{}, BlockSession{}).
		Name("keyring.sso.redirect")
}

// ssoSignedInRoutes are the routes for someone signed in: confirming a
// step-up by signing in again at the provider of a link the confirm page
// offers. Its callback is the one signing in uses.
func (k *Keyring[U]) ssoSignedInRoutes(route *routing.Router) {
	if !k.config.ssoRoutes() {
		return
	}
	route.Get("/confirm/sso/redirect", k.ssoReauthenticate).
		Middleware(RefuseWhileImpersonating{}, limitLoginOptions[U]{}, BlockSession{}).
		Name("keyring.sso.confirm")
}

// ssoCallbackRoutes is the callback, outside the guest and signed-in
// groups: what it's for decides the middleware it goes through.
func (k *Keyring[U]) ssoCallbackRoutes(route *routing.Router) {
	if !k.config.ssoRoutes() {
		return
	}
	route.Get("/auth/{provider}/callback", k.ssoCallback).
		Where("provider", ssoProviderPattern).
		Middleware(BlockSession{}).
		Name("keyring.sso.callback")

	// What a provider posts from its own site, and its servers: without
	// the session, its lock or the CSRF check (a session cookie sent back
	// would replace the browser's, and only a page of the application's
	// own could send the token). A route for each provider configured, so
	// an application's own POST routes under /auth stay its own, and a POST
	// for a name Keyring doesn't configure finds only the GET callback's
	// path: a 405.
	sessionless := route.Without(SessionlessMiddleware[U]()...)
	for _, name := range k.config.SSO.names() {
		if !ssoNamePattern.MatchString(name) {
			continue
		}
		path := "/auth/" + name
		// Where a provider that posts back (Apple, with
		// response_mode=form_post) sends the user. The cookie the sign in
		// was started with ties the POST to the browser instead
		// (sso_bindings.go).
		sessionless.Post(path+"/callback", func(r *web.Request) *web.Response { return k.ssoHold(r, name) }).
			Middleware(limitPostedLoginOptions[U]{})
		// Where a provider sends its server-to-server notifications
		// (Apple's, when a user stops using it with the application,
		// deletes their account or turns their relay address off or on),
		// each a JWT it signed.
		sessionless.Post(path+"/notifications", func(r *web.Request) *web.Response { return k.ssoNotify(r, name) }).
			Middleware(limitProviderNotifications[U]{})
	}
}

// SessionlessMiddleware is what a route a provider posts to leaves off, as
// Keyring's own POST /auth/{provider}/callback and /notifications do: the
// session, its lock and what Keyring wraps around it, the CSRF check, and
// Keyring's middleware that reads the session. Give it to an application's
// own POST route that calls [Keyring.HoldSSO]:
//
//	route.Post("/sign-up/apple/callback", holdApple).Without(keyring.SessionlessMiddleware[models.User]()...)
func SessionlessMiddleware[U any]() []web.Middleware {
	return []web.Middleware{
		middleware.StartSession{}, &middleware.StartSession{}, sessionLock{}, endUnsavedSignIns{}, noteSessionStart{},
		middleware.ValidateCSRFToken{}, AuthenticateSession[U]{}, RequirePasswordChange[U]{},
	}
}

// ssoProviderOf is the provider the route names: a 404 when it isn't
// configured, and the error a provider that can't be built fails with.
func (k *Keyring[U]) ssoProviderOf(r *web.Request) (string, *web.Response) {
	provider := r.PathValue("provider")
	if _, err := k.config.SSO.provider(provider); errors.Is(err, errUnknownProvider) {
		return "", web.Abort(http.StatusNotFound)
	} else if err != nil {
		return "", web.Fail(err)
	}

	return provider, nil
}

// ssoRedirect answers GET /auth/{provider}/redirect: a guest sent to the
// provider to sign in, as a redirect, or the URL as JSON for a frontend
// that goes there itself. "remember" is kept for the callback.
func (k *Keyring[U]) ssoRedirect(r *web.Request) *web.Response {
	provider, refused := k.ssoProviderOf(r)
	if refused != nil {
		return refused
	}

	to, err := k.startSSO(r, provider, ssoLogin, k.ssoRedirectURI(r, provider), SSOStart{Data: map[string]any{
		"remember": boolean(r.URL.Query().Get("remember")),
	}})
	if failed, ok := errors.AsType[*SSOFailed](err); ok {
		reportSSO(r, failed)

		return failedTo(r, k.loginURL(r), invalidOn(k.config.Username, k.ssoFailure(provider, ssoFailedMessage)))
	}
	if err != nil {
		return web.Fail(err)
	}

	return away(r, to)
}

// ssoReauthenticate answers GET /confirm/sso/redirect: the user sent back
// to the provider of a link the confirm page offers, to confirm the
// step-up by signing in there. A provider that reauthenticates is asked
// for a new sign in there and then (max_age=0, and prompt=login where it
// takes it), and any is told which account to use (login_hint). The link
// is the one "authenticator" names, the one the page showed, or the only
// one.
func (k *Keyring[U]) ssoReauthenticate(r *web.Request) *web.Response {
	user := auth.User[U](r)
	back := k.confirmURL(r)

	current, _, err := k.currentAttempt(r, purposeConfirm, idOf(user))
	if err != nil {
		return web.Fail(err)
	}
	if current == nil || current.Exhausted {
		return failedTo(r, back, refusedBecause(ReasonExpired, k.config.Username, expiredMessage))
	}

	link, err := k.ssoOption(r, user, current, laravelTrimmed(r.URL.Query().Get("authenticator")))
	if err != nil {
		return web.Fail(err)
	}
	if link == nil {
		return web.Abort(http.StatusNotFound)
	}

	provider, _ := metaValue(link.Meta, "provider").(string)
	start := SSOStart{Data: map[string]any{
		"user":          strconv.FormatInt(idOf(user), 10),
		"attempt":       current.ID,
		"authenticator": link.ID,
	}}
	if link.freshness == Reauthenticate {
		now := int64(0)
		start.MaxAge = &now
	}
	if email, ok := metaValue(link.Meta, "email").(string); ok {
		start.LoginHint = email
	}

	to, err := k.startSSO(r, provider, ssoConfirm, k.ssoRedirectURI(r, provider), start)
	if failed, ok := errors.AsType[*SSOFailed](err); ok {
		reportSSO(r, failed)

		return failedTo(r, back, invalidOn(k.config.Username, k.ssoFailure(provider, ssoFailedMessage)))
	}
	if err != nil {
		return web.Fail(err)
	}

	return away(r, to)
}

// ssoOption is the link among what the confirm can still ask for: the one
// with the ID given, else the one the page showed, else the only one.
func (k *Keyring[U]) ssoOption(r *web.Request, user *U, current *attempt, id string) (*authenticator, error) {
	authenticators, err := k.authenticatorsOf(r, user)
	if err != nil {
		return nil, err
	}

	var links []authenticator
	for _, option := range usefulFor(r, *current.Requirement, current.Verifications, answering(authenticators, purposeConfirm)) {
		if option.Factor == "sso" {
			links = append(links, option)
		}
	}
	if id == "" {
		id = current.Presented["sso"]
	}
	for _, link := range links {
		if link.ID == id {
			return &link, nil
		}
	}
	if len(links) == 1 {
		return &links[0], nil
	}

	return nil, nil
}

// ssoCallback answers GET /auth/{provider}/callback. The request its state
// names is looked at, and only taken once the middleware for what it's
// for has let the callback through, so a link that needs the user to
// confirm it's them first can still finish when they come back.
func (k *Keyring[U]) ssoCallback(r *web.Request) *web.Response {
	provider, refused := k.ssoProviderOf(r)
	if refused != nil {
		return refused
	}

	received, err := k.receivedSSO(r, provider)
	if err != nil {
		return web.Fail(err)
	}
	state, _ := received.String("state")
	var pending *AuthorizationRequest
	if state != "" {
		pending = findPendingSSO(r, state)
	}

	// Only Keyring's own requests finish here. One an application started
	// with StartSSO for something else is its own callback's to finish, so
	// it's spent, and this one isn't there for it.
	if pending != nil && !slices.Contains([]string{ssoLogin, ssoLink, ssoConfirm}, pending.Purpose) {
		if _, err := pullPendingSSO(r, pending.State); err != nil {
			return web.Fail(err)
		}

		return web.Abort(http.StatusNotFound)
	}

	// A state that isn't this browser's, or has expired, can never finish.
	// For someone signed in it fails straight away.
	if pending == nil && auth.Check(r) {
		return through(r, func(r *web.Request) *web.Response { return k.ssoUnknown(r, provider, state) }, auth.Authenticate{}, limitForms[U]{})
	}

	purpose := ssoLogin
	if pending != nil {
		purpose = pending.Purpose
	}

	switch purpose {
	case ssoLink:
		middleware := append([]web.Middleware{auth.Authenticate{}, RefuseWhileImpersonating{}}, k.config.ChangesMiddleware...)

		return through(r, func(r *web.Request) *web.Response { return k.ssoLinkBack(r, provider, *pending) }, append(middleware, limitForms[U]{})...)
	case ssoConfirm:
		// A confirm needs no recent verification: it's how the user gets
		// one.
		return through(r, func(r *web.Request) *web.Response { return k.ssoConfirmBack(r, provider, *pending) }, auth.Authenticate{}, RefuseWhileImpersonating{}, limitForms[U]{})
	}

	// A guest's callback can fail as often as it's sent, and each failure
	// is logged and dispatched, so it draws on the same limit as the
	// redirect that started it.
	return through(r, func(r *web.Request) *web.Response { return k.ssoLoginBack(r, provider) }, Guest[U]{}, limitLoginOptions[U]{})
}

// through runs the request through the middleware a route for its
// purpose would have, then the action.
func through(r *web.Request, action web.Next, middleware ...web.Middleware) *web.Response {
	next := action
	for _, m := range slices.Backward(middleware) {
		inner := next
		next = func(r *web.Request) *web.Response { return m.Handle(r, inner) }
	}

	return next(r)
}

// ssoUnknown answers a callback this browser has no live request for,
// while someone is signed in. One that expired says what it was for, and
// goes back to where it would have: a confirm to the confirm page, and a
// link to the page it was started from. Nothing is known of one used
// already, or someone else's: with a confirm in progress it was most
// likely that, so it goes back to the confirm page, and otherwise home.
func (k *Keyring[U]) ssoUnknown(r *web.Request, provider, state string) *web.Response {
	var expired *AuthorizationRequest
	if state != "" {
		var err error
		if expired, err = pullExpiredSSO(r, state); err != nil {
			return web.Fail(err)
		}
	}
	confirm := k.confirmURL(r)

	switch {
	case expired != nil && expired.Purpose == ssoConfirm:
		return failedTo(r, confirm, refusedBecause(ReasonExpired, k.config.Username, expiredMessage))
	case expired != nil && expired.Purpose == ssoLink:
		return failedTo(r, k.ssoReturnTo(r, expired), refusedBecause(ReasonExpired, "provider", enrollmentExpiredMessage))
	case expired == nil:
		current, _, err := k.currentAttempt(r, purposeConfirm, idOf(auth.User[U](r)))
		if err != nil {
			return web.Fail(err)
		}
		if current != nil {
			return failedTo(r, confirm, refusedBecause(ReasonExpired, k.config.Username, expiredMessage))
		}
	}

	return failedTo(r, k.ssoReturnTo(r, nil), invalidOn("provider", k.ssoFailure(provider, ssoFailedMessage)))
}

// ssoLoginBack signs in whoever linked the account the provider vouched
// for, as the login form would, and answers as it does. Failures go to the
// login page, which the user came from.
func (k *Keyring[U]) ssoLoginBack(r *web.Request, provider string) *web.Response {
	login := k.loginURL(r)

	identity, err := k.completeSSO(r, provider)
	if failed, ok := errors.AsType[*SSOFailed](err); ok {
		if failed.Reason == SSODenied {
			return statusResponse(r, "sso-cancelled", nil, login)
		}
		reportSSO(r, failed)
		if err := event.Dispatch(r, FactorFailed[U]{Factor: "sso", Purpose: purposeLogin, Identifying: true}); err != nil {
			return web.Fail(err)
		}

		return failedTo(r, login, invalidOn(k.config.Username, k.ssoFailure(provider, ssoFailedMessage)))
	}
	if err != nil {
		return web.Fail(err)
	}

	// A sign in that was half done in this browser is over, as the PHP
	// package's Keyring::attempt() forgets it.
	forgetPendingLogin(r)
	remember, _ := identity.Request.Data["remember"].(bool)
	asked := ticked{remember: remember}

	box := k.startTimebox(r)
	result, err := k.attemptSSO(r, identity, asked)
	if err != nil {
		box.wait()

		return failedTo(r, login, err)
	}

	switch {
	case result.refused != nil:
		box.wait()

		return failedTo(r, login, k.refusedOn(r, "sso", k.config.Username, *result.refused, ReasonInvalidCredentials, authFailed))
	case result.pending != nil:
		regenerateSession(r)
		if err := savePendingLogin(r, *result.pending); err != nil {
			return web.Fail(err)
		}

		return k.challenged(r)
	}

	alerts, err := k.completeSignIn(r, result.user, result.proved, asked.remember, false)
	if err != nil {
		return failedTo(r, login, err)
	}

	return k.authenticated(r, alerts)
}

// attemptSSO runs a sign in with a provider's identity up to signing in,
// as the PHP package's pipeline runs the SingleSignOn factor: only the
// address's limit counts it, as a passkey alone, since it names its own
// account; the user is whoever linked the account at the provider, and
// one nobody linked signs nobody in, as a wrong password.
func (k *Keyring[U]) attemptSSO(r *web.Request, identity *Identity, asked ticked) (signInResult[U], error) {
	const factor = "sso"

	if err := event.Dispatch(r, Attempting{Factor: factor, Purpose: purposeLogin}); err != nil {
		return signInResult[U]{}, err
	}

	limits := ipLimits(factor, clientIP(r), k.config.Limits)

	var identified *U
	var link *authenticator
	var result signInResult[U]
	stepRefused := false
	check := func() (bool, error) {
		found, user, err := k.identifySSO(r, identity)
		if err != nil || found == nil {
			return false, err
		}
		identified, link = user, found

		// A test may decide the provider's proof itself
		// (keyringtest.Fake): a pass proves what the link would, with
		// nothing from the provider, and accepts no identity.
		passes, decided := k.decision(r, factor)
		k.noteCheck(r, factor, passes || !decided)
		var proved verification
		switch {
		case decided && !passes:
			return false, nil
		case decided:
			// Marked as used, as the PHP package's VerifyFactor marks a
			// faked pass's authenticator.
			if err := markUsed(r, found.ID); err != nil {
				return false, err
			}
			proved = found.wouldProve(unixNow(r))
		default:
			proved = k.ssoProvedBy(r, *found, identity)
			meta, err := k.ssoBroughtUpToDate(*found, identity)
			if err != nil {
				return false, err
			}
			if err := saveLinkMeta(r, *found, meta, true); err != nil {
				return false, err
			}
			if err := k.keepRefreshToken(r, found.ID, identity); err != nil {
				return false, err
			}
			accepted := ProviderIdentityAccepted[U]{User: user, AuthenticatorID: found.ID, Identity: identity.withoutSecrets(), Purpose: ssoLogin}
			if err := event.Dispatch(r, accepted); err != nil {
				return false, err
			}
		}
		if err := event.Dispatch(r, FactorVerified[U]{User: user, Factor: factor}); err != nil {
			return false, err
		}

		owner := accountOf(k.config, user)
		authenticators, err := loadAuthenticators(r, k.config, owner, passwordOf(user) != "")
		if err != nil {
			return false, err
		}

		steps := &StepContext[U]{
			User: user, Factor: factor, Identifying: true,
			Attempt:  Attempt{Purpose: purposeLogin, Remember: asked.remember, Verifications: []Verification{verificationOf(proved)}},
			errorKey: k.config.Username, owner: owner,
		}
		required, err := k.runSteps(r, steps, authenticators, nil)
		if err != nil || required == nil {
			stepRefused = err == nil

			return false, err
		}

		if required.isMetBy([]verification{proved}) {
			result.user, result.proved = user, []verification{proved}
		} else {
			pending := startAttempt(r, k.config, user, []verification{proved}, *required, asked)
			steps.Attempt.noteOn(&pending)
			result.pending = &pending
		}

		return true, nil
	}
	onFailed := func(refused bool, retryAfter *int64) error {
		if refused {
			return event.Dispatch(r, Lockout{Factor: factor, RetryAfter: retryAfter})
		}
		if stepRefused {
			return nil
		}

		failure := FactorFailed[U]{User: identified, Factor: factor, Purpose: purposeLogin, Identifying: true}
		if link != nil {
			failure.AuthenticatorID = link.ID
		}

		return event.Dispatch(r, failure)
	}

	throttled, err := throttle(r, limits, k.config.Limits, check, onFailed)
	if err != nil {
		return signInResult[U]{}, err
	}

	switch throttled.result {
	case failed:
		return signInResult[U]{refused: &signInRefusal{}}, nil
	case lockedOut:
		if !throttled.announced {
			if err := event.Dispatch(r, Lockout{Factor: factor, RetryAfter: throttled.retryAfter}); err != nil {
				return signInResult[U]{}, err
			}
		}

		return signInResult[U]{refused: &signInRefusal{throttled: true, retryAfter: throttled.retryAfter}}, nil
	}

	return result, nil
}

// identifySSO is whose link the account at the provider is, as the PHP
// package's SingleSignOn::identify(): one stored under another user type
// than Config.AuthenticatableType belongs to another kind of account, one
// whose user can't be loaded is nobody's, and someone who may not sign in
// here is nobody too, as the PHP package's VerifyFactor finds nobody for
// them.
func (k *Keyring[U]) identifySSO(r *web.Request, identity *Identity) (*authenticator, *U, error) {
	row, err := k.ssoLinked(r, identity)
	if err != nil || row == nil || row.Type != k.config.AuthenticatableType {
		return nil, nil, err
	}

	user, err := k.users.Find(r, strconv.FormatInt(row.AuthenticatableID, 10))
	if err != nil || user == nil {
		return nil, nil, err
	}
	if !k.allowsSignIn(r, user) {
		return nil, nil, nil
	}

	found := row.authenticator

	return &found, user, nil
}

// ssoConfirmBack confirms the step-up the request was started for with
// the link it was started with, through the pipeline the confirm page's
// factors go through, so its limits, events and requirement apply as they
// do there. Done, it goes on to the page the confirm was for, and
// otherwise back to the confirm page.
func (k *Keyring[U]) ssoConfirmBack(r *web.Request, provider string, pending AuthorizationRequest) *web.Response {
	back := k.confirmURL(r)
	user := auth.User[U](r)

	current, _, err := k.currentAttempt(r, purposeConfirm, idOf(user))
	if err != nil {
		return web.Fail(err)
	}
	var link *authenticator
	if current != nil && current.ID == pending.Data["attempt"] {
		id, _ := pending.Data["authenticator"].(string)
		if link, err = k.ssoOption(r, user, current, id); err != nil {
			return web.Fail(err)
		}
		if link != nil && link.ID != id {
			link = nil
		}
	}

	// Someone else signed in on this browser since it was started, or the
	// confirm it was for is over: finished, expired, or replaced by one
	// asking for something else.
	if current == nil || link == nil || !ssoStartedBy(pending, user) {
		if _, err := pullPendingSSO(r, pending.State); err != nil {
			return web.Fail(err)
		}

		return failedTo(r, back, refusedBecause(ReasonExpired, k.config.Username, expiredMessage))
	}

	identity, err := k.completeSSO(r, provider)
	if failed, ok := errors.AsType[*SSOFailed](err); ok {
		if failed.Reason == SSODenied {
			return statusResponse(r, "sso-cancelled", nil, back)
		}
		reportSSO(r, failed)
		failure := FactorFailed[U]{User: user, Factor: "sso", Purpose: purposeConfirm, AuthenticatorID: link.ID, FirstFactor: current.firstFactor()}
		if err := event.Dispatch(r, failure); err != nil {
			return web.Fail(err)
		}

		return failedTo(r, back, invalidOn(k.config.Username, k.ssoFailure(provider, ssoFailedMessage)))
	}
	if err != nil {
		return web.Fail(err)
	}

	// Out of guesses, nothing can finish this attempt: the answer is
	// checked with no link, which fails it and keeps the account's counts
	// counting, as the confirm page's own answers do.
	r = r.WithContext(context.WithValue(r.Context(), ssoIdentityKey{}, identity))
	complete, res := k.checkAnswerWith(r, user, current, "sso", verifySSO[U], back, map[string]any{"authenticator": link.ID}, back)
	if !complete {
		return res
	}

	if err := k.confirmed(r, user, *current); err != nil {
		return web.Fail(err)
	}

	return k.confirmedAnswer(r)
}

// ssoLinkBack links the account the provider vouched for to the user who
// started the link. The same account linked to anyone else is refused
// without saying who, and one already linked to them is only brought up
// to date.
func (k *Keyring[U]) ssoLinkBack(r *web.Request, provider string, pending AuthorizationRequest) *web.Response {
	user := auth.User[U](r)
	back := k.ssoReturnTo(r, &pending)

	if !k.AllowsEnrollment(r, user) {
		if err := event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: "sso", Reason: "not_allowed"}); err != nil {
			return web.Fail(err)
		}

		return web.Fail(web.Errorf(http.StatusForbidden, "%s", verifyEmailFirstMessage))
	}

	refuse := func() *web.Response {
		if err := event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: "sso", Reason: "invalid"}); err != nil {
			return web.Fail(err)
		}

		return failedTo(r, back, invalidOn("provider", k.ssoFailure(provider, ssoLinkFailedMessage)))
	}

	// Someone else signed in on this browser since it was started.
	if !ssoStartedBy(pending, user) {
		if _, err := pullPendingSSO(r, pending.State); err != nil {
			return web.Fail(err)
		}

		return refuse()
	}

	identity, err := k.completeSSO(r, provider)
	if failed, ok := errors.AsType[*SSOFailed](err); ok {
		if failed.Reason == SSODenied {
			return statusResponse(r, "sso-cancelled", nil, back)
		}
		reportSSO(r, failed)

		return refuse()
	}
	if err != nil {
		return web.Fail(err)
	}

	kept := currentEnrollment(r, "sso", k.enrollmentOwner(user))
	if kept == nil || kept.ID != identity.Request.Data["enrollment"] {
		return failedTo(r, back, refusedBecause(ReasonExpired, "provider", enrollmentExpiredMessage))
	}

	linked, err := k.ssoLinked(r, identity)
	if err != nil {
		return web.Fail(err)
	}
	owner := accountOf(k.config, user)
	if linked != nil && (linked.Type != owner.kind || linked.AuthenticatableID != owner.id) {
		return refuse()
	}

	if linked != nil {
		meta, err := k.ssoBroughtUpToDate(linked.authenticator, identity)
		if err != nil {
			return web.Fail(err)
		}
		if err := saveLinkMeta(r, linked.authenticator, meta, false); err != nil {
			return web.Fail(err)
		}
		if err := k.keepRefreshToken(r, linked.ID, identity); err != nil {
			return web.Fail(err)
		}
		forgetEnrollment(r, "sso")
		accepted := ProviderIdentityAccepted[U]{User: user, AuthenticatorID: linked.ID, Identity: identity.withoutSecrets(), Purpose: ssoLink}
		if err := event.Dispatch(r, accepted); err != nil {
			return web.Fail(err)
		}
		updated := linked.authenticator
		updated.Meta = &meta

		return statusResponse(r, "authenticator-updated", ordered{{"authenticator", updated.present()}}, back)
	}

	// Nobody's link, but the account is a row's already, an unconfirmed
	// one or another link of it racing this one: the unique credential ID
	// would turn it away.
	taken, err := ssoTaken(r, identity)
	if err != nil {
		return web.Fail(err)
	}
	if taken {
		return refuse()
	}

	adding, err := k.ssoAdding(identity, *kept)
	if err != nil {
		return web.Fail(err)
	}
	if adding == nil {
		return web.Fail(errors.New("keyring: the callback hasn't the identity the link was started for"))
	}

	// Each enrollment adds its link once.
	claimed, err := claimEnrollment(r, *kept)
	if err != nil {
		return web.Fail(err)
	}
	if !claimed {
		return failedTo(r, back, refusedBecause(ReasonExpired, "provider", enrollmentExpiredMessage))
	}

	// The password, where linking takes it, was checked when the link
	// began, as for any other sign-in method.
	result, err := k.addAuthenticator(r, user, *adding, kept.flag(enrollmentProved), kept.flag(enrollmentPasswordConfirmed))
	if err != nil {
		if _, refused := errors.AsType[*web.InputError](err); refused {
			// The account lost its established second factor since the
			// link began without the password: begin again, with it.
			forgetEnrollment(r, "sso")

			return failedTo(r, back, err)
		}
		if db.IsUniqueViolation(err) {
			// Only when two links of one account race each other.
			return refuse()
		}
		// Saved, and then something failed, an AuthenticatorAdded
		// listener say: the session still gets its new ID. The failure
		// is the one returned.
		if result != nil {
			if also := k.enrolledWith(r, user, k.ssoProvedBy(r, result.authenticator, identity)); also != nil {
				laravel.Report(r, also)
			}
		}

		return k.refusedChange(r, user, err)
	}

	forgetEnrollment(r, "sso")
	if err := k.enrolledWith(r, user, k.ssoProvedBy(r, result.authenticator, identity)); err != nil {
		return web.Fail(err)
	}
	accepted := ProviderIdentityAccepted[U]{User: user, AuthenticatorID: result.authenticator.ID, Identity: identity.withoutSecrets(), Purpose: ssoLink}
	if err := event.Dispatch(r, accepted); err != nil {
		return web.Fail(err)
	}

	data := ordered{{"authenticator", result.authenticator.present()}}
	carryOn, err := k.pullDetour(r, user, enrollmentDetour)
	if err != nil {
		return web.Fail(err)
	}
	if carryOn != "" {
		data = append(data, MetaField{"continue", carryOn})
	}

	return statusResponse(r, "authenticator-added", data, back)
}

// ssoReturnTo is the page a link was started from, which was checked to
// be this site's when it was, else Home.
func (k *Keyring[U]) ssoReturnTo(r *web.Request, pending *AuthorizationRequest) string {
	if pending != nil {
		if back, ok := pending.Data["return"].(string); ok {
			return back
		}
	}

	return siteURL(r, k.config.Home)
}

// away sends the browser off to a provider: a redirect, the URL as JSON
// for a frontend that goes there itself, or for an Inertia visit, a full
// page load.
func away(r *web.Request, to string) *web.Response {
	switch {
	case wantsJSON(r):
		return web.JSON(struct {
			URL string `json:"url"`
		}{to})
	case len(r.Header.Values("X-Inertia")) > 0:
		res := web.Redirect(to)
		loadInFull(res)

		return res
	}

	return web.Redirect(to)
}

// failedTo answers a failure: the errors for a JSON request, as any
// form's, and for a browser on its way back from a provider, a redirect
// to the page given with them, since there's no form to go back to.
// Anything that isn't a validation error is answered as it is.
func failedTo(r *web.Request, to string, err error) *web.Response {
	invalid, ok := errors.AsType[*web.InputError](err)
	if to == "" || wantsJSON(r) || !ok {
		return web.Fail(err)
	}
	r.Session().FlashErrors("default", invalid.Fields)

	return web.Redirect(to)
}

// statusPages are the pages a status can send the user on to, by route
// name, as the PHP package's StatusResponse::PAGES.
var statusPages = []struct{ route, page string }{
	{"login", "login"},
	{"register", "register"},
	{"password.request", "forgot-password"},
	{"verification.notice", "verify-email"},
	{"keyring.login.challenge", "challenge"},
	{"keyring.confirm.challenge", "confirm"},
}

// statusResponse answers an action that's done with its status, as the PHP
// package's StatusResponse: for JSON, the status, its message, the name of
// Keyring's page the redirect goes to (when it's one), the redirect (when
// there's one) and the data, in that order; a browser goes there, or back
// without a redirect, with the status flashed, and the data flashed under
// keyring.result, encrypted whatever the session driver.
func statusResponse(r *web.Request, status string, data ordered, redirect string) *web.Response {
	if wantsJSON(r) {
		answer := ordered{{"status", status}, {"message", statusMessages[status]}}
		if redirect != "" {
			for _, page := range statusPages {
				if routed, err := urls.Route(r, page.route); err == nil && routed == redirect {
					answer = append(answer, MetaField{"page", page.page})

					break
				}
			}
			answer = append(answer, MetaField{"redirect", redirect})
		}

		return web.JSON(append(answer, data...))
	}

	if len(data) > 0 {
		encoded, err := json.Marshal(data)
		if err != nil {
			return web.Fail(err)
		}
		encrypted, err := crypt.EncryptString(r, string(encoded))
		if err != nil {
			return web.Fail(err)
		}
		r.Session().Flash(resultKey, encrypted)
	}

	if redirect == "" {
		return web.Back().With("status", status)
	}

	return web.Redirect(redirect).With("status", status)
}
