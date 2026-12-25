package keyring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Managing sign-in methods, one set of routes for every factor, as the PHP
// package's AuthenticatorController has them under /user/authenticators,
// behind Config.ChangesMiddleware (a fresh verification): adding one (POST
// /{factor}, then POST /{factor}/confirm), renaming it and choosing the
// default (PATCH /{authenticator}), removing it (DELETE /{authenticator}),
// and a challenge for a proof that lets one change past the freeze (POST
// /{factor}/proof-options). Every route but the proof's options takes the
// session lock, and confirm, proof-options, and removal draw on the keyring
// limiter (Limits.Forms), matching the PHP package's routes/keyring.php.

// Where an enrollment keeps what beginning it was given, as the PHP
// package's AuthenticatorController::PROVED and PASSWORD_CONFIRMED.
const (
	enrollmentProved            = "keyring.freeze_skipped"
	enrollmentPasswordConfirmed = "keyring.password_confirmed"
)

// The statuses managing sign-in methods answers with, as the PHP package's
// lang/en/status.php has them.
func init() {
	statusMessages["enrollment-started"] = "Finish setting up your new sign-in method."
	statusMessages["authenticator-added"] = "Sign-in method added."
	statusMessages["authenticator-updated"] = "Sign-in method updated."
	statusMessages["authenticator-removed"] = "Sign-in method removed."
}

// authenticatorRoutes adds the routes that manage sign-in methods, with
// Features.ManageAuthenticators, among the routes Config.ChangesMiddleware
// guards.
func (k *Keyring[U]) authenticatorRoutes(route *routing.Router) {
	if !k.config.Features.ManageAuthenticators {
		return
	}

	route.Prefix("/user/authenticators").Group(func(route *routing.Router) {
		route.Middleware(k.config.ChangesMiddleware...).Group(func(route *routing.Router) {
			route.Post("/{factor}", k.beginAdding).Middleware(BlockSession{}).Name("keyring.authenticators.store")
			route.Post("/{factor}/confirm", k.confirmAdding).Middleware(limitForms[U]{}, BlockSession{}).Name("keyring.authenticators.confirm")
			route.Post("/{factor}/proof-options", k.showProofOptions).Middleware(limitForms[U]{}, BlockSession{}).Name("keyring.authenticators.proof-options")
			route.Patch("/{authenticator}", k.changeAuthenticator).Middleware(BlockSession{}).Name("keyring.authenticators.update")
		})
		route.Delete("/{authenticator}", k.removeOne).Middleware(k.confirmChangeMiddleware("authenticator"), limitForms[U]{}, BlockSession{}).Name("keyring.authenticators.destroy")
	})
}

// ordered is a JSON object whose keys keep the order given, as a PHP
// array's do.
type ordered []MetaField

// MarshalJSON writes the fields in order.
func (o ordered) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	for i, field := range o {
		if i > 0 {
			out.WriteByte(',')
		}
		key, err := json.Marshal(field.Key)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(field.Value)
		if err != nil {
			return nil, err
		}
		out.Write(key)
		out.WriteByte(':')
		out.Write(value)
	}
	out.WriteByte('}')

	return out.Bytes(), nil
}

// resultKey is where a status answered to a browser flashes what came with
// it, encrypted, as the PHP package's StatusResponse::RESULT: a secret
// being set up or new recovery codes, for the page to show once.
const resultKey = "keyring.result"

// statusWith answers an action that's done with its status and what goes
// with it, as the PHP package's StatusResponse with data: for JSON, the
// status, its message and the data, in that order; a browser goes back
// with the status flashed, and the data flashed under keyring.result,
// encrypted whatever the session driver.
func statusWith(r *web.Request, status string, data ordered) *web.Response {
	return statusResponse(r, status, data, "")
}

// present is an authenticator as a page that manages sign-in methods shows
// it, as the PHP package's Factor::present(): its factor, ID, name, and
// when it was added and last used, with how many codes a set of recovery
// codes has left and whether it should be replaced.
func (a authenticator) present() ordered {
	var id, created any
	if !a.virtual {
		id, created = a.ID, presentedAt(a.CreatedAt)
	}

	presented := ordered{{"factor", a.Factor}, {"id", id}, {"name", a.Name}, {"createdAt", created}, {"lastUsedAt", presentedAt(a.LastUsedAt)}}
	if a.Factor == "recovery" {
		presented = append(presented, MetaField{"remaining", a.remaining}, MetaField{"replace", a.codeUsed})
	}
	// An emailed code hints at the address it goes to, as the PHP
	// package's EmailCode::present().
	if a.Factor == "email-code" {
		presented = append(presented, MetaField{"hint", a.hint})
	}
	// A link says which provider it's at and the address it had there
	// last, as the PHP package's SingleSignOn::present().
	if a.Factor == "sso" {
		presented = append(presented, MetaField{"provider", a.presentedProvider()}, MetaField{"email", metaValue(a.Meta, "email")})
	}

	return presented
}

// refusedChange answers a change that was refused: one refused for the
// freeze as the PHP package's SignInChangesFrozen answers JSON, a 422 on
// authenticator with the freeze and which factors could prove the change
// now, and as any validation error for a browser; anything else as it is.
func (k *Keyring[U]) refusedChange(r *web.Request, user *U, err error) *web.Response {
	frozen, ok := errors.AsType[*frozenError](err)
	if !ok {
		return web.Fail(err)
	}
	message := frozen.Error()
	if !wantsJSON(r) {
		return web.Fail(invalidOn("authenticator", message))
	}

	skip := []string{}
	if frozen.provable {
		skip, err = k.skipFactors(r, user)
		if err != nil {
			return web.Fail(err)
		}
	}

	return web.JSON(ordered{
		{"message", message},
		{"errors", ordered{{"authenticator", []string{message}}}},
		{"frozen", ordered{{"reason", frozen.freeze.Reason}, {"until", iso8601(frozen.freeze.Until)}, {"skip", skip}}},
	}).WithStatus(http.StatusUnprocessableEntity)
}

// enrollableFactor refuses a factor the user can't add, as the PHP
// package's enrollable(): a user who may not add one yet
// (AllowsEnrollment) gets a 403, written as enrollment_refused, and a
// factor that can't be added here a 404.
func (k *Keyring[U]) enrollableFactor(r *web.Request, user *U, factor string) error {
	if !k.AllowsEnrollment(r, user) {
		if err := event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: factor, Reason: "not_allowed"}); err != nil {
			return err
		}

		return web.Errorf(http.StatusForbidden, "%s", verifyEmailFirstMessage)
	}
	if !k.enrollable(factor) {
		return &web.Error{Status: http.StatusNotFound}
	}

	return nil
}

// beginAdding answers POST /user/authenticators/{factor}: it begins adding
// a sign-in method, and answers what the user needs to see, as the PHP
// package's AuthenticatorController::store(). Everything that could stop
// the confirm is asked for here, so the user isn't shown a code or a QR
// code that can't be saved: the password, when the account has no
// established second factor yet (password), and a proof of an established
// method, when it would replace one while the account is frozen (proof).
// The enrollment remembers both, and its one confirm uses them.
func (k *Keyring[U]) beginAdding(r *web.Request) *web.Response {
	user := auth.User[U](r)
	factor := r.PathValue("factor")
	if err := k.enrollableFactor(r, user, factor); err != nil {
		return web.Fail(err)
	}

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	// A name given now is kept for the confirm, which may not send one.
	// Anything that isn't text is left out of it.
	var errs validation.Errors
	if name, ok := input["name"].(string); ok && (!utf8.ValidString(name) || slices.Contains([]rune(name), 0)) {
		errs = append(errs, validation.FieldError{Field: "name", Messages: []string{invalidNameMessage}})
	}
	switch input["password"].(type) {
	case nil, string:
	default:
		errs = append(errs, validation.FieldError{Field: "password", Messages: []string{"The password field must be a string."}})
	}
	if errs != nil {
		return web.Fail(&web.InputError{Fields: errs})
	}

	u, err := k.keyringOf(r, user)
	if err != nil {
		return web.Fail(err)
	}
	passwordConfirmed := addsLikeAFactor(k.config, factor) && u.addsFactorsWithPassword()
	if passwordConfirmed {
		if err := k.confirmPasswordToAdd(r, user, factor, input); err != nil {
			return web.Fail(err)
		}
	}

	proved, err := k.proves(r, user, input, "replace", factor, nil)
	if err != nil {
		return web.Fail(err)
	}
	if !proved {
		if err := k.ensureMayAdd(r, user, factor, u); err != nil {
			return k.refusedChange(r, user, err)
		}
	}

	// Adding a code factor sends a code, wherever the user asks for it to
	// go, so it's counted with the step-ups' codes.
	if _, sends := k.config.codeSettingsOf(factor); sends {
		if err := k.sending(r, factor, accountOf(k.config, user), true); err != nil {
			return web.Fail(err)
		}
	}

	started, err := k.beginEnrollment(r, user, factor, input, u.all)
	if err != nil {
		return web.Fail(err)
	}
	started.state[enrollmentProved] = proved
	started.state[enrollmentPasswordConfirmed] = passwordConfirmed
	kept := k.newEnrollment(r, factor, k.enrollmentOwner(user), started.state)
	if started.id != "" {
		kept.ID = started.id
	}
	if err := putEnrollment(r, kept); err != nil {
		return web.Fail(err)
	}

	return statusWith(r, "enrollment-started", ordered{{"factor", factor}, {"enrollment", started.props}})
}

// ensureMayAdd refuses to begin adding a factor that would replace
// something the account counts on while it's frozen, such as new recovery
// codes, as the PHP package's ensureMayAdd(), so the user isn't shown codes
// that can't be saved. Saving it checks again.
func (k *Keyring[U]) ensureMayAdd(r *web.Request, user *U, factor string, u userKeyring) error {
	if k.config.multiple(factor) || !slices.ContainsFunc(u.of(factor), u.countsOn) {
		return nil
	}

	found, err := k.frozen(r, accountOf(k.config, user), u)
	if err != nil || found == nil {
		return err
	}

	return errors.Join(event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: factor, Reason: "frozen"}), &frozenError{freeze: *found, now: unixNow(r), provable: true})
}

// confirmAdding answers POST /user/authenticators/{factor}/confirm: it
// finishes adding the sign-in method once the user proves it works, as
// the PHP package's AuthenticatorController::confirm(). What let it past
// the freeze, or took the password, was given when it began. When it's
// refused anyway, because the account changed since, the enrollment is
// spent, and the client begins again.
//
// The answer has the new authenticator, the recovery codes that came with
// a first second factor, to show once, and where the user was going when
// sent to add one (continue), once the account can meet what sent them.
func (k *Keyring[U]) confirmAdding(r *web.Request) *web.Response {
	user := auth.User[U](r)
	factor := r.PathValue("factor")
	if err := k.enrollableFactor(r, user, factor); err != nil {
		return web.Fail(err)
	}

	// Only one this user began: what it remembers was given by them.
	kept, err := currentEnrollment(r, factor, k.enrollmentOwner(user))
	if err != nil {
		return web.Fail(err)
	}
	if kept == nil {
		return web.Fail(refusedBecause(ReasonExpired, k.errorKeyOf(factor), enrollmentExpiredMessage))
	}

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	if err := validateConfirm(k.config, factor, input); err != nil {
		return web.Fail(err)
	}

	all, err := k.managedAuthenticators(r, user)
	if err != nil {
		return web.Fail(err)
	}
	// A proof the factor turns down goes on record, whether it says no or
	// refuses it with a message of its own.
	new, err := k.confirmEnrollment(r, factor, *kept, input, all)
	if _, refused := errors.AsType[*web.InputError](err); refused || err == nil && new == nil {
		if err == nil {
			err = refusedBecause(ReasonInvalidProof, k.errorKeyOf(factor), invalidMessage)
		}

		return web.Fail(errors.Join(event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: factor, Reason: "invalid"}), err))
	}
	if err != nil {
		return web.Fail(err)
	}

	// Each enrollment adds its authenticator once, whichever copy of the
	// session it comes back in.
	claimed, err := claimEnrollment(r, *kept)
	if err != nil {
		return web.Fail(err)
	}
	if !claimed {
		return web.Fail(refusedBecause(ReasonExpired, k.errorKeyOf(factor), enrollmentExpiredMessage))
	}

	used, err := k.recoveryCodesUsed(r, user)
	if err != nil {
		return web.Fail(err)
	}

	signOutOthers, _ := booleanRule(input["sign_out_others"])
	result, err := k.addAuthenticator(r, user, *new, false, kept.flag(enrollmentPasswordConfirmed), kept.flag(enrollmentProved))
	forgetEnrollment(r, factor)
	if err != nil {
		if result == nil && db.IsUniqueViolation(err) {
			return web.Fail(errors.Join(
				event.Dispatch(r, EnrollmentRefused[U]{User: user, Factor: factor, Reason: "invalid"}),
				refusedBecause(ReasonInvalidProof, k.errorKeyOf(factor), invalidMessage),
			))
		}
		// Saved, and then something failed, an AuthenticatorAdded
		// listener say: the other sessions still go, if asked, and the
		// session still gets its new ID. The failure is the one returned.
		if result != nil {
			if also := k.afterAdding(r, user, result.authenticator, signOutOthers, used); also != nil {
				laravel.Report(r, also)
			}
		}

		return k.refusedChange(r, user, err)
	}

	if err := k.afterAdding(r, user, result.authenticator, signOutOthers, used); err != nil {
		return web.Fail(err)
	}

	data := ordered{{"authenticator", k.hinted(user, []authenticator{result.authenticator})[0].present()}}
	if result.codes != nil {
		data = append(data, MetaField{"recoveryCodes", result.codes})
	}
	// Where they were going when sent here, as data rather than a
	// redirect: a page with new recovery codes on it has to stay up until
	// they're saved. New recovery codes meet no requirement, so they'd only
	// be sent back here.
	if factor != "recovery" {
		carryOn, err := k.pullDetour(r, user, enrollmentDetour)
		if err != nil {
			return web.Fail(err)
		}
		if carryOn != "" {
			data = append(data, MetaField{"continue", carryOn})
		}
	}

	return statusWith(r, "authenticator-added", data)
}

// afterAdding is what follows a sign-in method being saved, as the PHP
// package's added(): the other sessions signed out, if asked, and the new
// method counted as verified in this session, which gets one new ID
// either way. New recovery codes prove nothing: confirming only says they
// were saved.
func (k *Keyring[U]) afterAdding(r *web.Request, user *U, saved authenticator, signOutOthers bool, used []verification) error {
	if err := k.recoveryCodesReplaced(r, user, used); err != nil {
		return err
	}
	if saved.Factor == "recovery" {
		if !signOutOthers {
			return nil
		}
		_, err := k.signOutOthers(r, user)

		return err
	}

	if !signOutOthers {
		return k.enrolled(r, user, saved)
	}

	// A copy of this session's cookie is shut out even when signing the
	// others out fails part way: the session still moves on.
	count, signedOut := k.signOutEverywhere(r, user, recordOf(r), reasonSignedOutEverywhere)
	moved := k.enrolled(r, user, saved)
	if moved == nil {
		k.renewRecaller(r, user)
	}
	if signedOut != nil {
		if moved != nil {
			laravel.Report(r, moved)
		}

		return signedOut
	}
	if moved != nil {
		return moved
	}

	return event.Dispatch(r, SessionsRevoked[U]{User: user, Count: count})
}

// enrolled counts a sign-in method the user just added as verified in this
// session, as the PHP package's SignIn::enrolled(): confirming it took
// proving it, here and now. Like any proof, it moves the session to a new
// ID and record, and the record's level goes up to what the session has
// proved now.
func (k *Keyring[U]) enrolled(r *web.Request, user *U, saved authenticator) error {
	return k.enrolledWith(r, user, saved.wouldProve(unixNow(r)))
}

// enrolledWith is enrolled with what adding the method proved, for a
// factor that knows better than now: a link to an identity provider that
// let the user straight through on an old session there.
func (k *Keyring[U]) enrolledWith(r *web.Request, user *U, proved verification) error {
	if err := k.rotateSession(r, user); err != nil {
		return err
	}
	recordAssurance(r, []verification{proved})

	if id := recordOf(r); id != "" {
		counted, err := k.provedBy(r, user)
		if err != nil {
			return err
		}

		return elevateSession(r, id, counted.level(0))
	}

	return nil
}

// ownedOrRefused is one of the user's authenticators, by its ID: asking for
// any other is the 404 a missing one gets, and goes on record, as the PHP
// package's AuthenticatorChanges::find().
func (k *Keyring[U]) ownedOrRefused(r *web.Request, user *U, id string) (authenticator, error) {
	all, err := k.managedAuthenticators(r, user)
	if err != nil {
		return authenticator{}, err
	}
	found, ok, err := k.ownedAmong(r, accountOf(k.config, user), all, id)
	if err != nil {
		return authenticator{}, err
	}
	if ok {
		return found, nil
	}
	if err := event.Dispatch(r, AccessRefused[U]{User: user, Resource: "authenticator", ID: id}); err != nil {
		return authenticator{}, err
	}

	return authenticator{}, &web.Error{Status: http.StatusNotFound}
}

// changeAuthenticator answers PATCH /user/authenticators/{authenticator}:
// it renames the authenticator, or makes it the default, as the PHP
// package's AuthenticatorController::update(). The default is what the
// challenge page asks for first: recovery codes are a fallback, never
// that, and a link to an identity provider, which never answers a
// challenge, can't be either. While the account is frozen, renaming an
// established one takes a proof of an established method, for giving it
// this name.
func (k *Keyring[U]) changeAuthenticator(r *web.Request) *web.Response {
	user := auth.User[U](r)
	chosen, err := k.ownedOrRefused(r, user, r.PathValue("authenticator"))
	if err != nil {
		return web.Fail(err)
	}

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	var errs validation.Errors
	var name *string
	if message, present := nameError(input, false); message != "" {
		errs = append(errs, validation.FieldError{Field: "name", Messages: []string{message}})
	} else if present {
		given := laravelTrimmed(input["name"].(string))
		name = &given
	}
	var isDefault *bool
	if value, present := input["default"]; present {
		var messages []string
		chosenDefault, ok := booleanRule(value)
		if !ok {
			messages = append(messages, "The default field must be true or false.")
		}
		if (chosen.Factor == "recovery" || !answersChallenges(chosen.Factor)) && filledValue(value) {
			messages = append(messages, "The default field is prohibited.")
		}
		if messages != nil {
			errs = append(errs, validation.FieldError{Field: "default", Messages: messages})
		} else {
			isDefault = &chosenDefault
		}
	}
	if errs != nil {
		return web.Fail(&web.InputError{Fields: errs})
	}

	proved := false
	if name != nil {
		if proved, err = k.proves(r, user, input, "rename", chosen.ID, name); err != nil {
			return web.Fail(err)
		}
	}

	updated, err := k.updateAuthenticator(r, user, chosen, name, isDefault, proved)
	if err != nil {
		return k.refusedChange(r, user, err)
	}

	return statusWith(r, "authenticator-updated", ordered{{"authenticator", k.hinted(user, []authenticator{updated})[0].present()}})
}

// filledValue reports whether a value counts as given, as Laravel's
// required rule (and so prohibited) reads it: not null, not text of only
// spaces, not an empty list.
func filledValue(value any) bool {
	switch value := value.(type) {
	case nil:
		return false
	case string:
		return laravelTrimmed(value) != ""
	case []any:
		return len(value) > 0
	case map[string]any:
		return len(value) > 0
	}

	return true
}

// removeOne answers DELETE /user/authenticators/{authenticator}: it
// removes the authenticator, as the PHP package's
// AuthenticatorController::destroy(), with the password when it's the last
// second factor, and a proof of an established method, for removing this
// one, when the account is frozen. Someone being signed in is often why a
// user changes how they sign in, so the other sessions can go with it
// (sign_out_others), keeping this one.
func (k *Keyring[U]) removeOne(r *web.Request) *web.Response {
	user := auth.User[U](r)
	id := r.PathValue("authenticator")

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	var errs validation.Errors
	password, isText := input["password"].(string)
	if input["password"] != nil && !isText {
		errs = append(errs, validation.FieldError{Field: "password", Messages: []string{"The password field must be a string."}})
	}
	signOutOthers := false
	if value, present := input["sign_out_others"]; present {
		chosen, ok := booleanRule(value)
		if !ok {
			errs = append(errs, validation.FieldError{Field: "sign_out_others", Messages: []string{"The sign out others field must be true or false."}})
		}
		signOutOthers = chosen
	}
	if errs != nil {
		return web.Fail(&web.InputError{Fields: errs})
	}

	// A proof of an established method, for removing this one, lets it
	// past the freeze.
	proved, err := k.proves(r, user, input, "remove", id, nil)
	if err != nil {
		return web.Fail(err)
	}

	owned := func() bool {
		all, err := k.managedAuthenticators(r, user)
		_, found := find(all, id)

		return err == nil && found
	}
	before := signOutOthers && owned()

	if err := k.removeAuthenticator(r, user, id, password, false, proved); err != nil {
		// Removed, and then something failed, an AuthenticatorRemoved
		// listener say: the other sessions still go, if asked. The
		// failure is the one returned.
		if before && !owned() {
			if _, also := k.signOutOthers(r, user); also != nil {
				laravel.Report(r, also)
			}
		}

		return k.refusedChange(r, user, err)
	}

	if signOutOthers {
		if _, err := k.signOutOthers(r, user); err != nil {
			return web.Fail(err)
		}
	}

	return statusWith(r, "authenticator-removed", nil)
}

// showProofOptions answers POST /user/authenticators/{factor}/proof-options:
// a challenge for one of the user's established authenticators of the
// factor to answer, to make one change while the account is frozen, as the
// PHP package's AuthenticatorController::proofOptions(): "remove" an
// authenticator (its ID as target), "rename" one to name, or "replace" a
// factor's (its key). The change's own request then sends the answer as
// proof. For a passkey, it's the options its browser signs.
func (k *Keyring[U]) showProofOptions(r *web.Request) *web.Response {
	user := auth.User[U](r)
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}

	var errs validation.Errors
	refuse := func(field, message string) {
		errs = append(errs, validation.FieldError{Field: field, Messages: []string{message}})
	}
	action := ""
	switch value := input["action"].(type) {
	case nil:
		refuse("action", "The action field is required.")
	case string:
		action = laravelTrimmed(value)
		switch {
		case action == "":
			refuse("action", "The action field is required.")
		case !slices.Contains(freezeActions, action):
			refuse("action", "The selected action is invalid.")
		}
	default:
		refuse("action", "The action field must be a string.")
	}
	target := ""
	switch value := input["target"].(type) {
	case nil:
		refuse("target", "The target field is required.")
	case string:
		target = laravelTrimmed(value)
		switch {
		case target == "":
			refuse("target", "The target field is required.")
		case utf8.RuneCountInString(target) > 255:
			refuse("target", "The target field must not be greater than 255 characters.")
		}
	default:
		refuse("target", "The target field must be a string.")
	}
	renaming := action == "rename"
	var name *string
	given := input["name"]
	if text, ok := given.(string); ok && laravelTrimmed(text) == "" {
		given = nil
	}
	switch {
	case given == nil && renaming:
		refuse("name", "The name field is required when action is rename.")
	case given == nil:
	case !renaming:
		refuse("name", "The name field is prohibited unless action is in rename.")
	default:
		if message, _ := nameError(input, false); message != "" {
			refuse("name", message)
		} else {
			text := laravelTrimmed(given.(string))
			name = &text
		}
	}
	if errs != nil {
		return web.Fail(&web.InputError{Fields: errs})
	}

	props, err := k.proofOptions(r, user, r.PathValue("factor"), action, target, name)
	if err != nil {
		return web.Fail(err)
	}

	return web.JSON(props)
}

// SignInMethods is what a page that manages sign-in methods needs to show
// a user's, from [Keyring.SignInMethods], with the keys a frontend reads.
type SignInMethods struct {
	// Authenticators are the user's sign-in methods, the password left
	// out, as the authenticator routes present them, each with whether
	// it's the default and whether the freeze holds it just now.
	Authenticators []SignInMethod `json:"authenticators"`
	// Enrollable are the keys of the factors the user can add, such as
	// totp and passkey.
	Enrollable []string `json:"enrollable"`
	// PasswordToAdd are the keys of those that take the current password
	// to add, sent as password when beginning.
	PasswordToAdd []string `json:"passwordToAdd"`
	// Frozen is why the account's established sign-in methods can't be
	// removed, replaced or renamed just now, or nil when they can.
	Frozen *Frozen `json:"frozen"`
	// HasSecondFactor is whether the account has a second factor:
	// recovery codes don't count.
	HasSecondFactor bool `json:"hasSecondFactor"`
}

// SignInMethod is one of the user's sign-in methods, as [SignInMethods]
// lists it.
type SignInMethod struct {
	Factor     string  `json:"factor"`
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	CreatedAt  *string `json:"createdAt"`
	LastUsedAt *string `json:"lastUsedAt"`
	// Remaining and Replace are a set of recovery codes': how many codes
	// it has left, and whether one has been used, which is when the user
	// should be asked to make a new set.
	Remaining *int  `json:"remaining,omitempty"`
	Replace   *bool `json:"replace,omitempty"`
	// Hint is an emailed code's: the address it goes to, as its first
	// character, ••• and the domain.
	Hint *string `json:"hint,omitempty"`
	// Provider and Email are a single sign-on link's: the provider's name in
	// config and the address it last reported for the account.
	Provider  *string `json:"provider,omitempty"`
	Email     *string `json:"email,omitempty"`
	IsDefault bool    `json:"isDefault"`
	// Frozen is whether the freeze holds it just now.
	Frozen bool `json:"frozen"`
}

// Frozen is why the account's established sign-in methods and recovery
// codes can't be removed, replaced or renamed just now: Reason is
// new-authenticator or recent-change, Until when it lifts (ISO 8601), and
// Message what to tell the user.
type Frozen struct {
	Reason  string `json:"reason"`
	Until   string `json:"until"`
	Message string `json:"message"`
}

// SignInMethods is the user's sign-in methods as a page that manages them
// shows them, as the Rust crate's sign_in_methods(): the PHP package's
// $user->keyring->all() with each factor's present(), the factors they can
// add, which take the password, and the freeze, as AuthenticatorChanges
// decides them.
func (k *Keyring[U]) SignInMethods(ctx context.Context, user *U) (SignInMethods, error) {
	u, err := k.keyringOf(ctx, user)
	if err != nil {
		return SignInMethods{}, err
	}
	found, err := k.frozen(ctx, accountOf(k.config, user), u)
	if err != nil {
		return SignInMethods{}, err
	}

	methods := SignInMethods{
		Authenticators:  []SignInMethod{},
		Enrollable:      []string{},
		PasswordToAdd:   []string{},
		HasSecondFactor: u.hasSecondFactor(),
	}
	for _, a := range offerOrder(u.all) {
		if a.virtual {
			continue
		}
		method := SignInMethod{Factor: a.Factor, ID: a.ID, Name: a.Name, IsDefault: a.IsDefault, Frozen: found != nil && u.countsOn(a)}
		if a.CreatedAt != nil {
			at := iso8601(a.CreatedAt.Unix())
			method.CreatedAt = &at
		}
		if a.LastUsedAt != nil {
			at := iso8601(a.LastUsedAt.Unix())
			method.LastUsedAt = &at
		}
		if a.Factor == "recovery" {
			remaining, replace := a.remaining, a.codeUsed
			method.Remaining, method.Replace = &remaining, &replace
		}
		if a.Factor == "email-code" {
			hint := a.hint
			method.Hint = &hint
		}
		if a.Factor == "sso" {
			if provider, ok := a.presentedProvider().(string); ok {
				method.Provider = &provider
			}
			if email, ok := metaValue(a.Meta, "email").(string); ok {
				method.Email = &email
			}
		}
		methods.Authenticators = append(methods.Authenticators, method)
	}
	if k.config.Features.ManageAuthenticators && k.AllowsEnrollment(ctx, user) {
		enrollable := append(k.config.webAuthnFactorKeys(), "totp", "recovery")
		enrollable = append(enrollable, k.config.codeFactorKeys()...)
		enrollable = append(enrollable, "sso")
		for _, factor := range enrollable {
			// A link to an identity provider, once there's one to link.
			if !k.enrollable(factor) || factor == "sso" && !k.config.ssoRoutes() {
				continue
			}
			// Recovery codes back up a factor, so they're offered to an
			// account with one, or a set to replace, as the confirm takes
			// them.
			if factor == "recovery" && !u.hasFactorToRecover() && !u.hasRecoveryCodes() {
				continue
			}
			methods.Enrollable = append(methods.Enrollable, factor)
			if addsLikeAFactor(k.config, factor) && u.addsFactorsWithPassword() {
				methods.PasswordToAdd = append(methods.PasswordToAdd, factor)
			}
		}
	}
	if found != nil {
		methods.Frozen = &Frozen{Reason: found.Reason, Until: iso8601(found.Until), Message: found.message(unixNow(ctx))}
	}

	return methods, nil
}
