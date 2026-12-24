package keyring_test

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// tokens is a primary factor of a test's own, as the contract app's
// partner: whoever a one-time token names. A "row" field aims it at one of
// their rows of the factor, which Verify then wants the secret "s3cret" of,
// and a "proof" of "wrong" fails Verify. It counts how often it's asked to
// stall.
type tokens struct {
	stalls *atomic.Int32
}

func (tokens) Validate(_ *web.Request, input map[string]any) error {
	if token, _ := input["token"].(string); token == "" {
		return &web.InputError{Fields: validation.Errors{{Field: "token", Messages: []string{"The token field is required."}}}}
	}

	return nil
}

func (tokens) Identify(r *web.Request, input map[string]any) (*keyring.Identified[user], error) {
	token, _ := input["token"].(string)
	id, ok, err := cache.Pull[int64](r, "test:token:"+token)
	if err != nil || !ok {
		return nil, err
	}
	found, err := db.Table("users").Where("id", "=", id).First[user](r)
	if err != nil {
		return nil, err
	}
	row, _ := input["row"].(string)

	return &keyring.Identified[user]{User: &found, AuthenticatorID: row}, nil
}

func (tokens) Verify(_ *web.Request, _ *user, shown keyring.PrimaryAuthenticator, input map[string]any) (bool, error) {
	if input["proof"] == "wrong" {
		return false, nil
	}
	if shown.ID != "" {
		return shown.Secret != nil && *shown.Secret == "s3cret", nil
	}

	return true, nil
}

func (f tokens) Stall(context.Context) {
	if f.stalls != nil {
		f.stalls.Add(1)
	}
}

// discovering is tokens that gives a browser options to start with.
type discovering struct{ tokens }

func (discovering) LoginOptions(*web.Request) (any, error) {
	return map[string]any{"challenge": "abc"}, nil
}

// tokenFactor is the tokens factor under the key "token", named by the
// token field.
func tokenFactor(identifies keyring.IdentifiesUsers[user]) keyring.PrimaryFactor[user] {
	return keyring.PrimaryFactor[user]{
		Key: "token", DefaultName: "Token", Identifies: identifies,
		Categories: []string{keyring.Knowledge}, IdentifiedBy: []string{"token"},
	}
}

// withTokens is Keyring with the tokens factor.
func withTokens(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(configure...).AddPrimaryFactor(tokenFactor(tokens{}))
}

// tokenFor is a one-time token naming the user.
func tokenFor(t testing.TB, client *laraveltest.Client, id int64) string {
	t.Helper()

	token := str.Random(20)
	if err := cache.Put(client.Context(), "test:token:"+token, id, time.Minute); err != nil {
		t.Fatal(err)
	}

	return token
}

// signedInFactors are the factors the last signed_in entry names.
func signedInFactors(t testing.TB, client *laraveltest.Client) string {
	t.Helper()

	var meta string
	for _, row := range events(t, client) {
		if row.Type == "signed_in" && row.Meta != nil {
			meta = *row.Meta
		}
	}

	return meta
}

func TestAPrimaryFactorOfTheAppsOwnSignsInAtItsRoute(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens())
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id)}).AssertOK().
		AssertJSONPath("status", "authenticated").
		AssertJSONPath("alerts", []any{})

	if !signedIn(t, b) {
		t.Fatal("the token didn't sign the browser in")
	}
	if got := signedInFactors(t, client); got != `{"factors":["token"]}` {
		t.Errorf("signed_in's meta is %s", got)
	}
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 1 {
		t.Errorf("the session's records are %+v", rows)
	}
}

func TestAWrongTokenIsRefusedOnItsFieldAndATokenSignsInOnce(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens())
	id := createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/login/token", map[string]any{"token": "nobodys"}).AssertStatus(422).
		AssertJSONPath("errors.token.0", "These credentials do not match our records.")

	token := tokenFor(t, client, id)
	browser(client, "Browser 2").PostJSON("/login/token", map[string]any{"token": token}).AssertOK()
	b := browser(client, "Browser 3")
	b.PostJSON("/login/token", map[string]any{"token": token}).AssertStatus(422).
		AssertJSONPath("errors.token.0", "These credentials do not match our records.")
	if signedIn(t, b) {
		t.Error("a spent token signed in again")
	}

	var failed int
	for _, row := range events(t, client) {
		if row.Type == "factor_failed" && row.Factor != nil && *row.Factor == "token" {
			failed++
		}
	}
	if failed != 2 {
		t.Errorf("%d factor_failed entries for the token, not 2", failed)
	}
}

func TestAPrimaryFactorsFieldsAreCheckedBeforeItsLimits(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens(func(cfg *keyring.Config) { cfg.Limits.PerIP = 1 }))
	b := browser(client, "Browser 1")

	for range 3 {
		b.PostJSON("/login/token", map[string]any{}).AssertStatus(422).
			AssertJSONPath("errors.token.0", "The token field is required.")
	}
	b.PostJSON("/login/token", map[string]any{"token": "nobodys"}).AssertStatus(422)
	b.PostJSON("/login/token", map[string]any{"token": "nobodys"}).AssertStatus(429)
}

func TestAPrimaryFactorStillAsksForTheSecondFactor(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id)}).AssertStatus(202).
		AssertJSONPath("status", "challenge").
		AssertJSONPath("page", "challenge")
	if signedIn(t, b) {
		t.Fatal("the token alone signed in a user with a second factor")
	}

	answer(b, "totp", code(client, 0)).AssertOK().AssertJSONPath("status", "authenticated")
	if got := signedInFactors(t, client); got != `{"factors":["token","totp"]}` {
		t.Errorf("signed_in's meta is %s", got)
	}
}

func TestOnlyAFactorThatStartsASignInHasTheRoutes(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens(func(cfg *keyring.Config) { cfg.Factors.Passkeys = false }))
	b := browser(client, "Browser 1")

	for _, factor := range []string{"unknown", "totp", "recovery", "security-key", "email-code", "passkey", "sso", "challenge"} {
		b.PostJSON("/login/"+factor, map[string]any{"code": "12345678"}).AssertStatus(404)
	}
	for _, factor := range []string{"unknown", "password", "token", "totp", "passkey"} {
		b.GetJSON("/login/" + factor + "/options").AssertStatus(404)
	}
}

func TestTheLoginFormsOwnFactorsSignInAtTheirKeys(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/login/password", map[string]any{"email": "taylor@example.test", "password": password}).
		AssertOK().AssertJSONPath("status", "authenticated")
	// Single sign-on only names someone through a provider's callback.
	browser(client, "Browser 2").PostJSON("/login/sso", map[string]any{}).AssertStatus(422).
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")
	// Passkeys keep their options' route.
	browser(client, "Browser 3").GetJSON("/login/passkey/options").AssertOK()
}

func TestAFactorThatNamesItsOwnUserGivesItsOptions(t *testing.T) {
	parallel(t)

	client := newApp(t, quick().AddPrimaryFactor(tokenFactor(discovering{})))

	browser(client, "Browser 1").GetJSON("/login/token/options").AssertOK().
		AssertJSONPath("options.challenge", "abc")
}

func TestARowThatIsntTheUsersOfTheFactorNamesNobody(t *testing.T) {
	parallel(t)

	stalls := &atomic.Int32{}
	client := newApp(t, quick().AddPrimaryFactor(tokenFactor(tokens{stalls: stalls})))
	id := createUser(t, client, "taylor@example.test")
	other := createUser(t, client, "other@example.test")
	secret, err := crypt.EncryptString(client.Context(), "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	theirs := addAuthenticator(t, client, other, db.Values{"factor": "token", "name": "Token", "secret": secret})
	app := addAuthenticator(t, client, id, db.Values{"factor": "totp", "name": "App", "secret": secret})
	b := browser(client, "Browser 1")

	for _, row := range []string{theirs, app, "nothing"} {
		b.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id), "row": row}).AssertStatus(422)
	}
	if stalls.Load() != 3 {
		t.Errorf("stalled %d times for 3 rows that named nobody", stalls.Load())
	}
}

func TestARowOfTheFactorIsCheckedWithItsSecretAndMarkedUsed(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	secret, err := crypt.EncryptString(client.Context(), "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	row := addAuthenticator(t, client, id, db.Values{"factor": "token", "name": "Token", "secret": secret})

	browser(client, "Browser 1").PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id), "row": row}).AssertOK()

	if used := authenticatorOf(t, client, row).LastUsedAt; used == nil {
		t.Error("the row wasn't marked used")
	}
	if got := signedInFactors(t, client); got != `{"factors":["token"]}` {
		t.Errorf("signed_in's meta is %s", got)
	}
}

// A factor named by the username counts failures in a row on the
// account, as the password does, and a reset clears them with the
// password's, as the Rust crate's audit has it: one that stayed refused
// would lock its owner out of it for good.
func TestAResetClearsAPrimaryFactorsFailuresInARow(t *testing.T) {
	parallel(t)

	named := tokenFactor(tokens{})
	named.IdentifiedBy = []string{"token", "email"}
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Limits.Consecutive = 10 }).AddPrimaryFactor(named))
	id := createUser(t, client, "taylor@example.test")

	for range 3 {
		browser(client, "Browser 1").PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id), "email": "taylor@example.test", "proof": "wrong"}).
			AssertStatus(422).AssertJSONPath("errors.token.0", "These credentials do not match our records.")
	}
	counted := func() int {
		n, err := db.Table("keyring_failure_counts").Where("factor", "=", "token").Count(client.Context())
		if err != nil {
			t.Fatal(err)
		}

		return n
	}
	if counted() != 1 {
		t.Fatal("the token's failures in a row weren't counted")
	}

	clearAccount(t, client, "taylor@example.test")
	if n := counted(); n != 0 {
		t.Errorf("clearing the account left %d of the token's failures in a row", n)
	}
}

func TestRegisterRefusesAPrimaryFactorThatCantWork(t *testing.T) {
	parallel(t)

	good := tokenFactor(tokens{})
	cases := map[string]func(f *keyring.PrimaryFactor[user]){
		"lowercase letters, digits and dashes": func(f *keyring.PrimaryFactor[user]) { f.Key = "Token" },
		"of one of Keyring's own factors":      func(f *keyring.PrimaryFactor[user]) { f.Key = "passkey" },
		"of a code factor":                     func(f *keyring.PrimaryFactor[user]) { f.Key = "text" },
		"nothing to identify users with":       func(f *keyring.PrimaryFactor[user]) { f.Identifies = nil },
		"no DefaultName":                       func(f *keyring.PrimaryFactor[user]) { f.DefaultName = " " },
		"proves no category":                   func(f *keyring.PrimaryFactor[user]) { f.Categories = nil },
		"isn't keyring.Knowledge":              func(f *keyring.PrimaryFactor[user]) { f.Categories = []string{keyring.Address} },
	}
	for want, change := range cases {
		factor := good
		change(&factor)
		k := quick().AddCodeFactor(keyring.CodeFactor[user]{Key: "text", DefaultName: "Text", Sender: &texts{}}).AddPrimaryFactor(factor)
		if err := registerError(t, k); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: Register answered %v", want, err)
		}
	}
	if err := registerError(t, quick().AddPrimaryFactor(good).AddPrimaryFactor(good)); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("a factor given twice: Register answered %v", err)
	}
	if err := registerError(t, quick().AddPrimaryFactor(good)); err != nil {
		t.Errorf("a good factor: Register answered %v", err)
	}
}

// A primary factor's key is the process's, as the Rust crate has it: one
// application's primary factor and another's code factor can't share it,
// though two applications can have the same primary factor.
func TestAPrimaryFactorsKeyIsTheProcesss(t *testing.T) {
	parallel(t)

	primary := tokenFactor(tokens{})
	primary.Key = "process-primary"
	code := keyring.CodeFactor[user]{Key: "process-code", DefaultName: "Text", Sender: &texts{}}
	if err := registerError(t, quick().AddPrimaryFactor(primary).AddCodeFactor(code)); err != nil {
		t.Fatalf("the first application: Register answered %v", err)
	}

	if err := registerError(t, quick().AddPrimaryFactor(primary)); err != nil {
		t.Errorf("the same primary factor again: Register answered %v", err)
	}
	asCode := keyring.CodeFactor[user]{Key: "process-primary", DefaultName: "Text", Sender: &texts{}}
	if err := registerError(t, quick().AddCodeFactor(asCode)); err == nil || !strings.Contains(err.Error(), "the process's") {
		t.Errorf("a code factor with a primary factor's key: Register answered %v", err)
	}
	asPrimary := tokenFactor(tokens{})
	asPrimary.Key = "process-code"
	if err := registerError(t, quick().AddPrimaryFactor(asPrimary)); err == nil || !strings.Contains(err.Error(), "the process's") {
		t.Errorf("a primary factor with a code factor's key: Register answered %v", err)
	}
}

func TestARouteOfTheAppsOwnSignsInWithAPrimaryFactor(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens(), webRoutes(attempting))
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/own/token", map[string]any{"token": "nobodys"}).AssertStatus(422).
		AssertJSONPath("errors.token.0", "These credentials do not match our records.")
	b.PostJSON("/own/token", map[string]any{"token": tokenFor(t, client, id)}).AssertOK().
		AssertJSONPath("status", "authenticated")
	if !signedIn(t, b) {
		t.Error("the app's own route didn't sign the browser in")
	}
	// A factor the app hasn't got.
	browser(client, "Browser 2").PostJSON("/own/totp", map[string]any{}).AssertStatus(404)
}

// attempting is a route of the application's own that signs in with the
// factor it names, as Keyring.Attempt does, for guests under the session
// lock.
func attempting(route *routing.Router) {
	route.Post("/own/{factor}", func(r *web.Request) *web.Response {
		res, err := keyring.From[user](r).Attempt(r, r.PathValue("factor"))
		if err != nil {
			return web.Fail(err)
		}

		return res
	}).Middleware(keyring.Guest[user]{}, keyring.BlockSession{})
}

// magic is a primary factor of a test's own named by the address typed
// beside its code, so it counts under the name's and the account's limits
// as the password does, as the Rust crate's MagicCode: the code "magic" is
// right for anyone. It counts how often it's asked to stall.
type magic struct {
	stalls *atomic.Int32
}

func (magic) Validate(_ *web.Request, input map[string]any) error {
	var errors validation.Errors
	for _, field := range []string{"email", "code"} {
		if value, _ := input[field].(string); value == "" {
			errors = append(errors, validation.FieldError{Field: field, Messages: []string{"The " + field + " field is required."}})
		}
	}
	if len(errors) > 0 {
		return &web.InputError{Fields: errors}
	}

	return nil
}

func (magic) Identify(r *web.Request, input map[string]any) (*keyring.Identified[user], error) {
	email, _ := input["email"].(string)
	found, err := db.Table("users").Where("email", "=", email).Get[user](r)
	if err != nil || len(found) == 0 {
		return nil, err
	}

	return &keyring.Identified[user]{User: &found[0]}, nil
}

func (magic) Verify(_ *web.Request, _ *user, _ keyring.PrimaryAuthenticator, input map[string]any) (bool, error) {
	return input["code"] == "magic", nil
}

func (f magic) Stall(context.Context) {
	if f.stalls != nil {
		f.stalls.Add(1)
	}
}

// magicFactor is the magic factor under the key "magic".
func magicFactor(stalls *atomic.Int32) keyring.PrimaryFactor[user] {
	return keyring.PrimaryFactor[user]{
		Key: "magic", DefaultName: "Magic code", Identifies: magic{stalls: stalls},
		Categories: []string{keyring.Knowledge}, IdentifiedBy: []string{"email", "code"},
	}
}

func TestTheAppsOwnStepsRunAfterAPrimaryFactorsProof(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens().Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, refuseBlocked{})
	}))
	id := createUser(t, client, "taylor@example.test")
	rename(t, client, "taylor@example.test", "Blocked Taylor")
	b := browser(client, "Browser 1")

	b.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id)}).AssertStatus(422).
		AssertJSONPath("errors", map[string]any{"token": []any{"These credentials do not match our records."}})
	if signedIn(t, b) {
		t.Fatal("a step's refusal signed in")
	}

	// Right, then refused: no wrong answer.
	if failures := loggedOf(t, client, "factor_failed"); len(failures) != 0 {
		t.Errorf("factor_failed was logged: %+v", failures)
	}
}

func TestAFactorNamedByTheUsernameHasTheNamesLimits(t *testing.T) {
	parallel(t)

	client := newApp(t, quick().AddPrimaryFactor(magicFactor(nil)))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 5 {
		b.PostJSON("/login/magic", map[string]any{"email": "taylor@example.test", "code": "wrong"}).AssertStatus(422).
			AssertJSONPath("errors", map[string]any{"email": []any{"These credentials do not match our records."}})
	}
	b.PostJSON("/login/magic", map[string]any{"email": "taylor@example.test", "code": "magic"}).AssertStatus(429).
		AssertJSONPath("errors.email.0", "Too many login attempts. Please try again in 60 seconds.")
	if signedIn(t, b) {
		t.Fatal("a factor over its limit signed in")
	}

	// Each factor counts under its own key: the password is still fine.
	signIn(b, "taylor@example.test", password).AssertOK()
}

func TestFailuresInARowLockAPrimaryFactorForTheAccountItFound(t *testing.T) {
	parallel(t)

	var locked []keyring.AccountLocked[user]
	listening := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.AccountLocked[user]) error {
			locked = append(locked, e)

			return nil
		}))
	})
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 0
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 3
	}).AddPrimaryFactor(magicFactor(nil)), listening)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 3 {
		b.PostJSON("/login/magic", map[string]any{"email": "taylor@example.test", "code": "wrong"}).AssertStatus(422)
	}

	// The third failure locked the factor for Taylor, and said so.
	if len(locked) != 1 || locked[0].User == nil || locked[0].User.Email != "taylor@example.test" || locked[0].Factor != "magic" {
		t.Errorf("AccountLocked was dispatched as %+v", locked)
	}

	// From then on the right code is refused too, whoever sends it.
	browser(client, "Browser 2").PostJSON("/login/magic", map[string]any{"email": "taylor@example.test", "code": "magic"}).AssertStatus(429).
		AssertJSONPath("errors.email.0", "Too many failed attempts. Reset your password to sign in again.").
		AssertJSONPath("reason", "account_locked")
	if signedIn(t, b) {
		t.Fatal("a locked factor signed in")
	}

	// The password counts its failures apart.
	signIn(b, "taylor@example.test", password).AssertOK()
}

// A refusal the account's limits make without saying so is answered as a
// wrong code, after the time the factor's proof would have taken; and a
// missing field is answered by the factor's own validation first, alike
// for that account and anyone else.
func TestAMissingFieldIsAnsweredAlikeWhetherOrNotTheAccountIsRefused(t *testing.T) {
	parallel(t)

	stalls := &atomic.Int32{}
	client := newApp(t, quick().AddPrimaryFactor(magicFactor(stalls)))
	client.FreezeSecond()
	refused := createUser(t, client, "taylor@example.test")
	createUser(t, client, "abigail@example.test")
	// Taylor's magic code is refused without saying so: failures in a row
	// past the cap, on record.
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_failure_counts").Insert(client.Context(), db.Values{
		"id": "01kmfailure000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": refused,
		"factor": "magic", "authenticator": "magic", "failures": 100, "known_failures": 0,
		"locked_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	// The right code is refused as a wrong one, having spent the time.
	b.PostJSON("/login/magic", map[string]any{"email": "taylor@example.test", "code": "magic"}).AssertStatus(422).
		AssertJSONPath("errors", map[string]any{"email": []any{"These credentials do not match our records."}})
	if stalls.Load() != 1 {
		t.Errorf("a quiet refusal stalled %d times, want once", stalls.Load())
	}

	for _, email := range []string{"taylor@example.test", "abigail@example.test"} {
		b.PostJSON("/login/magic", map[string]any{"email": email}).AssertStatus(422).
			AssertJSONPath("errors", map[string]any{"code": []any{"The code field is required."}})
	}
}

// Someone the application keeps out is nobody, after the time checking
// their proof would have taken.
func TestAUserKeptOutIsNobodyAfterAStall(t *testing.T) {
	parallel(t)

	stalls := &atomic.Int32{}
	client := newApp(t, quick().AllowSignInWhen(notBanned).AddPrimaryFactor(tokenFactor(tokens{stalls: stalls})))
	id := createUser(t, client, "taylor@example.test")
	ban(t, client)
	b := browser(client, "Browser 1")

	b.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id)}).AssertStatus(422).
		AssertJSONPath("errors.token.0", "These credentials do not match our records.")
	if signedIn(t, b) {
		t.Fatal("a user kept out signed in")
	}
	if stalls.Load() != 1 {
		t.Errorf("stalled %d times, want once", stalls.Load())
	}
}

func TestAPartnersLinkIsNeverOfferedOnTheChallengePage(t *testing.T) {
	parallel(t)

	client := newApp(t, withTokens())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	// A row of the factor's, as an application might keep a link.
	addAuthenticator(t, client, id, db.Values{"factor": "token", "name": "Token"})
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertStatus(202)
	page := b.GetJSON("/login/challenge").AssertOK().JSON[map[string]any]()
	props, _ := page["props"].(map[string]any)
	var offered []string
	if shown, ok := props["authenticator"].(map[string]any); ok {
		offered = append(offered, shown["factor"].(string))
	}
	alternatives, _ := props["alternatives"].([]any)
	for _, alternative := range alternatives {
		offered = append(offered, alternative.(map[string]any)["factor"].(string))
	}
	if strings.Join(offered, ",") != "totp" {
		t.Errorf("the challenge offers %v", offered)
	}

	if status := b.PostJSON("/login/challenge/token", map[string]any{"code": "anything"}).Status; status < 400 {
		t.Errorf("the challenge took the factor's answer with %d", status)
	}
	if signedIn(t, b) {
		t.Error("the factor answered the challenge")
	}
}

// nothingToOffer is tokens with no options to give.
type nothingToOffer struct{ tokens }

func (nothingToOffer) LoginOptions(*web.Request) (any, error) {
	return nil, nil
}

func TestAFactorWithNoOptionsToGiveAnswers404(t *testing.T) {
	parallel(t)

	client := newApp(t, quick().AddPrimaryFactor(tokenFactor(nothingToOffer{})))

	browser(client, "Browser 1").GetJSON("/login/token/options").AssertStatus(404)
}

func TestAFactorsOptionsAreLimitedAsThePasskeysAre(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Limits.LoginOptions = 2 }).AddPrimaryFactor(tokenFactor(discovering{})))
	client.FreezeSecond()
	b := browser(client, "Browser 1")

	b.GetJSON("/login/token/options").AssertOK()
	b.GetJSON("/login/token/options").AssertOK()
	b.GetJSON("/login/token/options").AssertStatus(429)
}

// A factor that says its proofs are phishing resistant and bound to their
// device has them count so, from its route and from SignInAs alike.
func TestAPrimaryFactorsPhishingResistanceAndDeviceBindingReachItsProof(t *testing.T) {
	parallel(t)

	for _, bound := range []bool{true, false} {
		t.Run(fmt.Sprintf("bound %v", bound), func(t *testing.T) {
			factor := tokenFactor(tokens{})
			factor.PhishingResistant, factor.DeviceBound = bound, bound
			client := newApp(t, quick(ssoOn).AddPrimaryFactor(factor), webRoutes(func(route *routing.Router) {
				signingUp(route)
				route.Get("/strong", ok).Middleware(keyring.RequireAssurance[user]{Level: keyring.AAL1, PhishingResistant: true, DeviceBound: true})
			}))
			client.FreezeSecond()
			reached := func(b *laraveltest.Client, how string) {
				t.Helper()

				if got := b.GetJSON("/strong").Status == 200; got != bound {
					t.Errorf("%s: the route let the proof through: %v", how, got)
				}
			}

			id := createUser(t, client, "taylor@example.test")
			fromRoute := browser(client, "Browser 1")
			fromRoute.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id)}).AssertOK()
			reached(fromRoute, "its route")

			newcomer := newUserWithoutPassword(t, client, "new@example.test")
			row := addAuthenticator(t, client, newcomer.ID, db.Values{"factor": "token", "name": "Token"})
			signedUp := browser(client, "Browser 2")
			signedUp.PostJSON("/sign-in-as", map[string]any{"user": newcomer.ID, "link": row}).AssertOK()
			reached(signedUp, "SignInAs")
		})
	}
}

func TestAPrimaryAuthenticatorKeepsItsSecretsOutOfItsFormatting(t *testing.T) {
	parallel(t)

	secret, meta := "s3cret", `{"pin":"1234"}`
	shown := keyring.PrimaryAuthenticator{ID: "a", Name: "Token", Secret: &secret, Meta: &meta}

	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, value := range []any{shown, &shown} {
			got := fmt.Sprintf(format, value)
			if !strings.Contains(got, "[redacted]") || strings.Contains(got, "s3cret") || strings.Contains(got, "1234") {
				t.Errorf("%s of %T is %s", format, value, got)
			}
		}
	}
}
