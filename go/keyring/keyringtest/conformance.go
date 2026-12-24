package keyringtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/str"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// The checks [Conformance] runs, by name, in the order they run: the PHP
// package's KeyringConformance test methods without test_keyring_.
const (
	// SignsInWithAPasswordOrAsksForMore: a correct password signs the user
	// in or leads to the challenge page.
	SignsInWithAPasswordOrAsksForMore = "signs_in_with_a_password_or_asks_for_more"
	// KeepsItsMandatoryPipelineSteps: no mandatory pipeline step was
	// dangerously removed or replaced ([keyring.Keyring.DangerouslyChangedSteps])
	// that the application hasn't acknowledged in
	// [Conformance].AcknowledgedDangerousSteps.
	KeepsItsMandatoryPipelineSteps = "keeps_its_mandatory_pipeline_steps"
	// TakesPasswordsOf64Characters: Passwords.Max is at least 64.
	TakesPasswordsOf64Characters = "takes_passwords_of_64_characters"
	// HoldsARefusalForLongerThanAPasswordHashTakes: one password hash takes
	// less time than Timebox, so a refusal that hashes doesn't take longer
	// than one that doesn't.
	HoldsARefusalForLongerThanAPasswordHashTakes = "holds_a_refusal_for_longer_than_a_password_hash_takes"
	// LimitsHowOftenAnAccountIsSentAResetLink: password resets have a
	// Passwords.ResetThrottle. Skipped while resets are off.
	LimitsHowOftenAnAccountIsSentAResetLink = "limits_how_often_an_account_is_sent_a_reset_link"
	// GivesTheSameErrorForWrongPasswordsAndUnknownAccounts: a wrong
	// password and an unknown account get the same error.
	GivesTheSameErrorForWrongPasswordsAndUnknownAccounts = "gives_the_same_error_for_wrong_passwords_and_unknown_accounts"
	// RegistersATakenAddressLikeAFreeOne: registering with a taken address
	// is answered the same as a free one, and signs nobody in. Skipped while
	// registration is off, or with Registration.RevealTaken.
	RegistersATakenAddressLikeAFreeOne = "registers_a_taken_address_like_a_free_one"
	// ProtectsEmailAndPassword: the user model refuses to change protected
	// attributes outside Keyring's flows (its Updating hook calls
	// [keyring.Keyring.GuardChanges]). Skipped when nothing is protected.
	ProtectsEmailAndPassword = "protects_email_and_password"
	// RequiresAFreshVerificationToChangeSignInMethods: adding a sign-in
	// method needs a recent verification. Skipped when users can't add any.
	RequiresAFreshVerificationToChangeSignInMethods = "requires_a_fresh_verification_to_change_sign_in_methods"
	// RequiresARecentVerificationToEndOtherSessions: ending other sessions
	// without a recent verification asks for one (423).
	RequiresARecentVerificationToEndOtherSessions = "requires_a_recent_verification_to_end_other_sessions"
	// LetsEveryEnrollableFactorBeginEnrolling: every factor a user can add
	// begins adding, but single sign-on, which needs a provider to send the
	// user to. Skipped when users can't add any.
	LetsEveryEnrollableFactorBeginEnrolling = "lets_every_enrollable_factor_begin_enrolling"
	// RevokesTheSessionOnSignOut: signing out ends the session's record.
	RevokesTheSessionOnSignOut = "revokes_the_session_on_sign_out"
	// AnnouncesEachSessionThatEnds: signing out announces the ended session
	// once, with a [keyring.RegisteredSessionEnded].
	AnnouncesEachSessionThatEnds = "announces_each_session_that_ends"
	// CanNoteWhichEndedSessionsWereAnnounced: keyring_sessions has the
	// columns that note which ended sessions were announced, which the
	// sweep needs.
	CanNoteWhichEndedSessionsWereAnnounced = "can_note_which_ended_sessions_were_announced"
	// ChecksTheSessionOnEverySignedInRoute: every route that starts a
	// session or runs auth.Session runs [keyring.AuthenticateSession], and
	// some route does.
	ChecksTheSessionOnEverySignedInRoute = "checks_the_session_on_every_signed_in_route"
)

// Checks is every check [Conformance] runs, in order.
var Checks = []string{
	SignsInWithAPasswordOrAsksForMore,
	KeepsItsMandatoryPipelineSteps,
	TakesPasswordsOf64Characters,
	HoldsARefusalForLongerThanAPasswordHashTakes,
	LimitsHowOftenAnAccountIsSentAResetLink,
	GivesTheSameErrorForWrongPasswordsAndUnknownAccounts,
	RegistersATakenAddressLikeAFreeOne,
	ProtectsEmailAndPassword,
	RequiresAFreshVerificationToChangeSignInMethods,
	RequiresARecentVerificationToEndOtherSessions,
	LetsEveryEnrollableFactorBeginEnrolling,
	RevokesTheSessionOnSignOut,
	AnnouncesEachSessionThatEnds,
	CanNoteWhichEndedSessionsWereAnnounced,
	ChecksTheSessionOnEverySignedInRoute,
}

// Status is how a check went.
type Status int

const (
	Passed Status = iota
	// Failed is a guarantee that doesn't hold, with what's wrong and what to
	// do about it.
	Failed
	// Skipped is a check that doesn't apply, with why: the setup doesn't
	// use what it checks. A skip isn't a pass.
	Skipped
)

// Outcome is how a check went, and what it said.
type Outcome struct {
	Status  Status
	Message string
}

// Conformance checks that an application's setup still keeps Keyring's
// guarantees, as the PHP package's KeyringConformance trait and the Rust
// crate's: its policy, factors, user model and routes. Run it from a test
// of the application's own:
//
//	func TestKeyring(t *testing.T) {
//		keyringtest.Conformance[models.User]{
//			App: func(t testing.TB) *laraveltest.Client {
//				return laraveltest.New(t, bootstrap.Options(), laraveltest.RefreshDatabase)
//			},
//			User: func(t testing.TB, client *laraveltest.Client) *models.User {
//				user := client.Create(factories.User, func(u *models.User) { u.Password = hashed("password") })
//				return &user
//			},
//		}.Run(t)
//	}
//
// Each check is a subtest named as [Checks] names it, on an application of
// its own from App, as each of the PHP package's is a test of its own on a
// fresh database, so go test -run picks checks as it picks tests. A check
// for a feature that's off is skipped, with why.
//
// The timing check times a hash on the test machine, so it's a guide to
// the servers, not a measurement of them. Bcrypt is timed at 12 rounds, or
// the application's BCRYPT_ROUNDS if that's higher, unless
// ProductionHashRounds says what production uses.
//
// Not ported from the PHP package's: that a session registry returns what
// it revokes and keeps a session's handle when it moves, as Keyring for Go
// has one registry, keyring_sessions, migrated with its own migrations;
// and the bcrypt half of the password length check, as Laravel for Go only
// hashes with bcrypt, so there's nothing to switch to.
type Conformance[U auth.Authenticatable] struct {
	// App makes the application to check, a new one each time it's
	// called.
	App func(t testing.TB) *laraveltest.Client
	// User makes a new user on the application each time it's called,
	// whose password is Password, whose address is verified, and who has
	// no sign-in methods but the password.
	User func(t testing.TB, client *laraveltest.Client) *U
	// Username is what the user signs in with, the field Keyring's
	// Config.Username names: their Email when it's nil.
	Username func(user *U) string
	// Password is the users' password: "password" when it's empty.
	Password string
	// Registration is the form the application's CreatesNewUsers accepts
	// for an address, when it validates more than name, the address,
	// password and password_confirmation.
	Registration func(address string) map[string]any
	// ProductionHashRounds are the bcrypt rounds production hashes with,
	// when they differ from the tests'.
	ProductionHashRounds int
	// AcknowledgedUncheckedRoutes are the URIs of routes that start a
	// session without Keyring's session middleware on purpose. A revoked or
	// timed out session keeps working on them.
	AcknowledgedUncheckedRoutes []string
	// AcknowledgedDangerousSteps are the mandatory pipeline steps the
	// application dangerously removes or replaces on purpose, by name
	// (keyring.StepEnsureNotRiskLocked, say), as the PHP package's
	// keyringAcknowledgedDangerousSteps().
	AcknowledgedDangerousSteps []string
	// Update saves changes to a user the way the application's own code
	// does, for the check that protected attributes can't change outside
	// Keyring's flows: [model.Update] when it's nil, which runs the user
	// model's Updating hook. An application with
	// [keyring.Config].GuardChangesManually, which calls
	// [keyring.Keyring.GuardChanges] from its own code rather than a hook,
	// gives the function that does.
	Update func(ctx context.Context, user *U, values db.Values) error
}

// Run runs every check as a subtest, or only those named, failing one
// whose guarantee doesn't hold and skipping one that doesn't apply.
func (c Conformance[U]) Run(t *testing.T, only ...string) {
	t.Helper()

	for _, name := range Checks {
		if len(only) > 0 && !slices.Contains(only, name) {
			continue
		}
		t.Run(name, func(t *testing.T) {
			outcome := c.Check(t, name)
			switch outcome.Status {
			case Failed:
				t.Error(outcome.Message)
			case Skipped:
				t.Skip(outcome.Message)
			}
		})
	}
}

// Check runs one check, on an application of its own that lasts as long
// as t, and says how it went. A check that can't run at all fails the
// test. Give each check a t of its own, as Run does: on PostgreSQL,
// RefreshDatabase keeps each application in a transaction until its test
// ends, so two at once can wait on each other's rows.
func (c Conformance[U]) Check(t testing.TB, name string) Outcome {
	t.Helper()

	run := conformanceRun[U]{c: c, t: t}
	switch name {
	case SignsInWithAPasswordOrAsksForMore:
		return run.signsIn()
	case KeepsItsMandatoryPipelineSteps:
		return run.mandatorySteps()
	case TakesPasswordsOf64Characters:
		return run.longPasswords()
	case HoldsARefusalForLongerThanAPasswordHashTakes:
		return run.timebox()
	case LimitsHowOftenAnAccountIsSentAResetLink:
		return run.resetThrottle()
	case GivesTheSameErrorForWrongPasswordsAndUnknownAccounts:
		return run.sameError()
	case RegistersATakenAddressLikeAFreeOne:
		return run.registersAlike()
	case ProtectsEmailAndPassword:
		return run.protects()
	case RequiresAFreshVerificationToChangeSignInMethods:
		return run.needsFresh()
	case RequiresARecentVerificationToEndOtherSessions:
		return run.needsRecentToEndSessions()
	case LetsEveryEnrollableFactorBeginEnrolling:
		return run.beginsEnrolling()
	case RevokesTheSessionOnSignOut:
		return run.revokesOnSignOut()
	case AnnouncesEachSessionThatEnds:
		return run.announces()
	case CanNoteWhichEndedSessionsWereAnnounced:
		return run.announcementColumns()
	case ChecksTheSessionOnEverySignedInRoute:
		return run.routesChecked()
	}
	t.Fatalf("keyringtest: there's no conformance check named %q", name)

	return Outcome{}
}

func passed() Outcome {
	return Outcome{Status: Passed}
}

func failed(format string, args ...any) Outcome {
	return Outcome{Status: Failed, Message: fmt.Sprintf(format, args...)}
}

func skipped(reason string) Outcome {
	return Outcome{Status: Skipped, Message: reason}
}

// conformanceRun is one check's run.
type conformanceRun[U auth.Authenticatable] struct {
	c      Conformance[U]
	t      testing.TB
	client *laraveltest.Client
	kt     *Keyring[U]
}

// app is the check's application, made on first use, with the helpers.
func (r *conformanceRun[U]) app() (*laraveltest.Client, *Keyring[U]) {
	r.t.Helper()

	if r.client == nil {
		r.client = r.c.App(r.t)
		r.kt = New[U](r.t, r.client)
	}

	return r.client, r.kt
}

// config is Keyring's settings.
func (r *conformanceRun[U]) config() keyring.Config {
	_, kt := r.app()

	return kt.k.Config()
}

// user makes a new user.
func (r *conformanceRun[U]) user() *U {
	r.t.Helper()

	client, _ := r.app()

	return r.c.User(r.t, client)
}

func (r *conformanceRun[U]) password() string {
	if r.c.Password == "" {
		return "password"
	}

	return r.c.Password
}

// username is what the user signs in with.
func (r *conformanceRun[U]) username(user *U) string {
	if r.c.Username != nil {
		return r.c.Username(user)
	}

	return emailOf(user)
}

// emailOf is the user's Email, a string or *string field, as Keyring reads
// it.
func emailOf[U any](user *U) string {
	field := reflect.ValueOf(user).Elem().FieldByName("Email")
	if field.Kind() == reflect.Pointer {
		if field.IsNil() {
			return ""
		}
		field = field.Elem()
	}
	if field.Kind() != reflect.String {
		return ""
	}

	return field.String()
}

// path is the path of one of Keyring's routes, under its Prefix.
func (r *conformanceRun[U]) path(path string) string {
	prefix := strings.Trim(r.config().Prefix, "/")
	if prefix == "" {
		return path
	}

	return "/" + prefix + path
}

// browser is a browser of its own that asks for JSON.
func (r *conformanceRun[U]) browser() *laraveltest.Client {
	client, _ := r.app()

	return client.NewBrowser().WithHeader("Accept", "application/json")
}

// signedIn reports whether the browser is signed in, asked as a frontend
// would.
func (r *conformanceRun[U]) signedIn(b *laraveltest.Client) bool {
	return b.GetJSON(r.path("/user/sessions")).Status == 200
}

func (r *conformanceRun[U]) signsIn() Outcome {
	user := r.user()
	b := r.browser()
	res := b.PostJSON(r.path("/login"), map[string]any{r.config().Username: r.username(user), "password": r.password()})
	switch {
	case res.Status != 200 && res.Status != 202:
		return failed("A correct password should either sign in or lead to the challenge page, but POST %s answered %d: %s", r.path("/login"), res.Status, res.Body)
	case res.Status == 200 && !r.signedIn(b):
		return failed("A correct password should either sign in or lead to the challenge page, but POST %s answered 200 and the browser isn't signed in: GET %s didn't answer 200.", r.path("/login"), r.path("/user/sessions"))
	}

	return passed()
}

func (r *conformanceRun[U]) mandatorySteps() Outcome {
	_, kt := r.app()

	var unacknowledged []string
	for _, step := range kt.k.DangerouslyChangedSteps() {
		if !slices.Contains(r.c.AcknowledgedDangerousSteps, step) && !slices.Contains(unacknowledged, step) {
			unacknowledged = append(unacknowledged, step)
		}
	}
	if len(unacknowledged) > 0 {
		return failed("Mandatory pipeline steps were removed or replaced: %s. If you meant to, list them in AcknowledgedDangerousSteps.", strings.Join(unacknowledged, ", "))
	}

	return passed()
}

func (r *conformanceRun[U]) longPasswords() Outcome {
	if most := r.config().Passwords.Max; most < 64 {
		return failed("Passwords.Max is %d: it should allow passwords of at least 64 characters.", most)
	}

	return passed()
}

func (r *conformanceRun[U]) timebox() Outcome {
	client, _ := r.app()
	timebox := r.config().Timebox
	rounds := r.c.ProductionHashRounds
	if rounds == 0 {
		rounds = max(12, hash.From(client.Context()).Rounds)
	}

	took := time.Duration(math.MaxInt64)
	for range 3 {
		started := time.Now()
		if _, err := (hash.Hasher{Rounds: rounds}).Make(str.Random(32)); err != nil {
			return failed("A password couldn't be hashed at %d rounds, so how long one takes is unknown: %v. Give the rounds production hashes with in ProductionHashRounds.", rounds, err)
		}
		took = min(took, time.Since(started))
	}
	if took >= timebox {
		return failed("One password hash took %dms here and Timebox is %dms, so a refusal that hashes takes longer than one that doesn't, and shows which accounts exist. Set Timebox comfortably above what a hash takes on your servers, or give the rounds production hashes with in ProductionHashRounds.",
			took.Milliseconds(), timebox.Milliseconds())
	}

	return passed()
}

func (r *conformanceRun[U]) resetThrottle() Outcome {
	cfg := r.config()
	if !cfg.Features.ResetPasswords {
		return skipped("Password resets are off: turn on Features.ResetPasswords.")
	}
	if cfg.Passwords.ResetThrottle <= 0 {
		return failed("Passwords.ResetThrottle is zero, so one account can be sent a reset link as often as anyone asks, from as many addresses as they have. Set it to how long an account waits between links: a minute is what a new Laravel app has.")
	}

	return passed()
}

func (r *conformanceRun[U]) sameError() Outcome {
	user := r.user()
	field := r.config().Username
	refused := func(username string) (string, bool) {
		b := r.browser()
		res := b.PostJSON(r.path("/login"), map[string]any{field: username, "password": "definitely-wrong"})

		return ErrorsOf(res).First(field), r.signedIn(b)
	}

	wrong, wrongIn := refused(r.username(user))
	unknown, unknownIn := refused("nobody-" + strings.ToLower(str.Random(12)) + "@example.com")
	switch {
	case wrong == "":
		return failed("A wrong password should be refused with an error on %s.", field)
	case wrong != unknown:
		return failed("Login errors must not reveal which accounts exist: a wrong password got %q, an unknown account %q.", wrong, unknown)
	case wrongIn || unknownIn:
		return failed("A refused sign in signed someone in.")
	}

	return passed()
}

func (r *conformanceRun[U]) registration(address string) map[string]any {
	if r.c.Registration != nil {
		return r.c.Registration(address)
	}

	return map[string]any{
		"name":                  "Avery Quinn",
		r.config().Email:        address,
		"password":              "Xk4-mR9vTq2-Lw7bZp5-Hd3n",
		"password_confirmation": "Xk4-mR9vTq2-Lw7bZp5-Hd3n",
	}
}

func (r *conformanceRun[U]) registersAlike() Outcome {
	cfg := r.config()
	if !cfg.Features.Registration || cfg.Registration.RevealTaken {
		return skipped("Registration is off, or Registration.RevealTaken lets it say when an address is taken.")
	}

	type answer struct {
		Status   int
		Body     any
		Errors   Errors
		SignedIn bool
	}
	taken := emailOf(r.user())
	free := "nobody-" + strings.ToLower(str.Random(12)) + "@example.com"
	var answers []answer
	for _, address := range []string{taken, free} {
		b := r.browser()
		res := b.PostJSON(r.path("/register"), r.registration(address))
		var body any
		_ = json.Unmarshal([]byte(res.Body), &body)
		answers = append(answers, answer{Status: res.Status, Body: body, Errors: ErrorsOf(res), SignedIn: r.signedIn(b)})
	}

	takenAnswer, freeAnswer := answers[0], answers[1]
	switch {
	case len(freeAnswer.Errors) > 0:
		return failed("Your CreatesNewUsers refused the form: %v. Give one it accepts in Registration.", freeAnswer.Errors)
	case !reflect.DeepEqual(takenAnswer, freeAnswer):
		return failed("Registration must answer the same for an address that has an account, but a taken one got %+v and a free one %+v. Don't check in your CreatesNewUsers whether it's taken: Keyring does.", takenAnswer, freeAnswer)
	case freeAnswer.SignedIn:
		return failed("Registering must not sign a new user in, or a taken address would show.")
	}

	return passed()
}

func (r *conformanceRun[U]) protects() Outcome {
	client, kt := r.app()
	protected := kt.k.ProtectedAttributes()
	if len(protected) == 0 {
		return skipped("Nothing is protected: Features.UpdatePasswords protects the password, and Features.EmailChanges the address.")
	}

	update := r.c.Update
	if update == nil {
		update = model.Update[U]
	}
	user := r.user()
	var problems []string
	for _, attribute := range protected {
		value := "changed-" + strings.ToLower(str.Random(12)) + "@example.com"
		if attribute == "password" {
			value = "something-new-and-long"
		}
		err := update(client.Context(), user, db.Values{attribute: value})
		switch _, refused := errors.AsType[*keyring.ProtectedAttributeError](err); {
		case err == nil:
			problems = append(problems, fmt.Sprintf("The [%s] attribute changed outside a Keyring flow: call Keyring.GuardChanges from the user model's Updating hook. If the application calls it from its own code instead (GuardChangesManually), give Conformance.Update the function that saves users through it.", attribute))
		case !refused:
			problems = append(problems, fmt.Sprintf("Saving [%s] outside a Keyring flow failed, but not because it's protected: %v", attribute, err))
		}
	}
	if len(problems) > 0 {
		return failed("%s", strings.Join(problems, " "))
	}

	return passed()
}

// enrollable is the factors the user can add, or a skip when there are
// none.
func (r *conformanceRun[U]) enrollable(user *U) ([]string, *Outcome) {
	client, kt := r.app()
	if !r.config().Features.ManageAuthenticators {
		return nil, &Outcome{Status: Skipped, Message: noEnrollable}
	}
	methods, err := kt.k.SignInMethods(client.Context(), user)
	if err != nil {
		r.t.Fatal(err)
	}
	if len(methods.Enrollable) == 0 {
		return nil, &Outcome{Status: Skipped, Message: noEnrollable}
	}

	return methods.Enrollable, nil
}

const noEnrollable = "No sign-in methods to set up: turn some factors on, and Features.ManageAuthenticators."

func (r *conformanceRun[U]) needsFresh() Outcome {
	client, kt := r.app()
	user := r.user()
	factors, skip := r.enrollable(user)
	if skip != nil {
		return *skip
	}

	enroll := r.path("/user/authenticators/" + factors[0])
	aDayAgo := client.Now().Add(-24 * time.Hour)
	res := kt.ActingAs(user, Assurance(keyring.AAL1).FreshAt(aDayAgo)).WithHeader("Accept", "application/json").PostJSON(enroll, map[string]any{})
	if res.Status != 423 {
		return failed("Adding a sign-in method without a recent verification should ask for one (423), but POST %s answered %d.", enroll, res.Status)
	}

	return passed()
}

func (r *conformanceRun[U]) needsRecentToEndSessions() Outcome {
	client, kt := r.app()
	user := r.user()

	sessions := r.path("/user/sessions")
	aDayAgo := client.Now().Add(-24 * time.Hour)
	res := kt.ActingAs(user, Assurance(keyring.AAL1).FreshAt(aDayAgo)).WithHeader("Accept", "application/json").Delete(sessions)
	if res.Status != 423 {
		return failed("Ending other sessions without a recent verification should ask for one (423), but DELETE %s answered %d.", sessions, res.Status)
	}

	return passed()
}

func (r *conformanceRun[U]) beginsEnrolling() Outcome {
	_, kt := r.app()
	user := r.user()
	factors, skip := r.enrollable(user)
	if skip != nil {
		return *skip
	}

	// Its first second factor takes the password, typed again. Each factor
	// begins for a user of its own: one user beginning them all would press
	// more forms in a minute than Limits.Forms lets them.
	var problems []string
	for i, factor := range factors {
		if i > 0 {
			user = r.user()
		}
		res := kt.ActingAs(user, Assurance(keyring.AAL1)).WithHeader("Accept", "application/json").
			PostJSON(r.path("/user/authenticators/"+factor), map[string]any{"password": r.password()})
		// Linking an identity provider begins by asking it where to send
		// the user, which a test can't do without one standing in for it.
		// Without a provider named, it asks which.
		began := res.Status == 200
		if factor == "sso" {
			began = res.Status == 422 && len(ErrorsOf(res)["provider"]) > 0
		}
		if !began {
			problems = append(problems, fmt.Sprintf("%s answered %d: %s", factor, res.Status, res.Body))
		}
	}
	if len(problems) > 0 {
		return failed("Every sign-in method should begin enrolling: %s", strings.Join(problems, "; "))
	}

	return passed()
}

// signInAndOut signs a new user in on a session with a record, then signs
// out: the record's ID and the handle the sessions list gave it, or how
// the check failed.
func (r *conformanceRun[U]) signInAndOut() (string, string, *Outcome) {
	_, kt := r.app()
	user := r.user()

	// Any request registers the session.
	signedIn := kt.ActingAs(user, Assurance(keyring.AAL1)).WithHeader("Accept", "application/json")
	res := signedIn.GetJSON(r.path("/user/sessions"))
	record := recordOf(res)
	if res.Status != 200 || record == "" {
		return "", "", &Outcome{Status: Failed, Message: fmt.Sprintf("Signed-in sessions should be registered: is Keyring's AuthenticateSession on the web group? GET %s answered %d: %s", r.path("/user/sessions"), res.Status, res.Body)}
	}
	var listed struct {
		Sessions []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessions"`
	}
	_ = json.Unmarshal([]byte(res.Body), &listed)
	handle := ""
	for _, session := range listed.Sessions {
		if session.Current {
			handle = session.ID
		}
	}

	if out := signedIn.PostJSON(r.path("/logout"), map[string]any{}); out.Status >= 400 {
		return "", "", &Outcome{Status: Failed, Message: fmt.Sprintf("Signing out answered %d: %s", out.Status, out.Body)}
	}

	return record, handle, nil
}

// recordOf is the record the session a response ended with is on.
func recordOf(res *webtest.Response) string {
	sent := res
	if len(res.Redirects) > 0 {
		sent = res.Redirects[0]
	}
	if sent.Request == nil || !sent.Request.HasSession() {
		return ""
	}
	id, _ := sent.Request.Session().Value[string]("keyring.session")

	return id
}

func (r *conformanceRun[U]) revokesOnSignOut() Outcome {
	client, _ := r.app()
	record, _, problem := r.signInAndOut()
	if problem != nil {
		return *problem
	}

	revoked, err := db.Table("keyring_sessions").Where("id", "=", record).WhereNotNull("revoked_at").Exists(client.Context())
	if err != nil {
		r.t.Fatal(err)
	}
	if !revoked {
		return failed("Signing out should revoke the registered session.")
	}

	return passed()
}

func (r *conformanceRun[U]) announces() Outcome {
	client, _ := r.app()
	events := eventtest.New(client, eventtest.Only(keyring.RegisteredSessionEnded{}))
	_, handle, problem := r.signInAndOut()
	if problem != nil {
		return *problem
	}

	announced := events.Dispatched[keyring.RegisteredSessionEnded]()
	switch {
	case len(announced) != 1:
		return failed("Signing out should announce the session that ended, once, and it was announced %d times. Nothing is announced while a transaction the test opened itself is still open: the announcement waits for it to commit.", len(announced))
	case announced[0].Handle != handle:
		return failed("The session that ended should be announced by the handle it had.")
	case announced[0].Reason != "logged_out":
		return failed("Signing out should be announced as logged_out, not %s.", announced[0].Reason)
	}

	return passed()
}

func (r *conformanceRun[U]) announcementColumns() Outcome {
	client, _ := r.app()
	if _, err := db.Exec(client.Context(), "select announced_at, end_reason, announce_attempts, announce_after from keyring_sessions where 1 = 0"); err != nil {
		return failed("keyring_sessions is missing the columns that note which ended sessions were announced (announced_at, end_reason, announce_attempts, announce_after): run Keyring's migrations. %v", err)
	}

	return passed()
}

func (r *conformanceRun[U]) routesChecked() Outcome {
	client, _ := r.app()
	listed := client.Command("route:list --json")
	var routes []struct {
		URI        string   `json:"uri"`
		Middleware []string `json:"middleware"`
	}
	if err := json.Unmarshal([]byte(listed.Stdout), &routes); err != nil {
		r.t.Fatalf("keyringtest: route:list --json printed %q: %v", listed.Stdout, err)
	}

	var unchecked []string
	checked := false
	for _, route := range routes {
		has := func(prefix string) bool {
			return slices.ContainsFunc(route.Middleware, func(name string) bool { return strings.HasPrefix(name, prefix) })
		}
		authenticates := has("keyringauth.com/go.AuthenticateSession[")
		checked = checked || authenticates
		if (has("go.laravel.com/middleware.StartSession") || has("go.laravel.com/auth.Session[")) && !authenticates &&
			!slices.Contains(r.c.AcknowledgedUncheckedRoutes, route.URI) && !slices.Contains(unchecked, route.URI) {
			unchecked = append(unchecked, route.URI)
		}
	}
	if !checked {
		return failed("No route runs Keyring's AuthenticateSession, so no session is checked, registered or ended anywhere: leave Sessions.Middleware on, so Keyring adds it to the web group, or add keyring.AuthenticateSession to every group that starts a session.")
	}
	if len(unchecked) > 0 {
		return failed("These routes start a session without Keyring's session middleware, so a session that was revoked or timed out keeps working on them: %s. Keep them in the web group, where Keyring adds AuthenticateSession, or list them in AcknowledgedUncheckedRoutes.", strings.Join(unchecked, ", "))
	}

	return passed()
}
