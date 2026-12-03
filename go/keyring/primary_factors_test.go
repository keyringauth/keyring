package keyring_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"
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
	client := newApp(t, quick().AddPrimaryFactor(tokenFactor(discovering{})))

	browser(client, "Browser 1").GetJSON("/login/token/options").AssertOK().
		AssertJSONPath("options.challenge", "abc")
}

func TestARowThatIsntTheUsersOfTheFactorNamesNobody(t *testing.T) {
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

func TestARouteOfTheAppsOwnSignsInWithAPrimaryFactor(t *testing.T) {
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
