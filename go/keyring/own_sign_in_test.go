package keyring_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/keyringphp/keyring/go/keyring"
)

// signingUp adds routes of the application's own that sign people up with
// the fake provider, as the PHP package's docs write them: GET
// /sign-up/idp answers the URL to send the browser to (remembering it with
// ?remember), and its callback signs someone who signed up already in
// through the pipeline, and creates, links and signs in anyone else. POST
// /sign-in-as signs the user in with the link given, or the password
// without one, and POST /own/sso with an identity of a subject nobody
// linked.
func signingUp(route *routing.Router) {
	route.Get("/sign-up/idp", func(r *web.Request) *web.Response {
		start := keyring.SSOStart{Data: map[string]any{"remember": r.URL.Query().Has("remember")}}
		to, err := keyring.From[user](r).StartSSO(r, "idp", "sign-up", "http://localhost/sign-up/idp/callback", start)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(map[string]any{"url": to})
	})
	route.Get("/sign-up/idp/callback", func(r *web.Request) *web.Response {
		k := keyring.From[user](r)
		identity, err := k.CompleteSSO(r, "idp")
		if err != nil {
			return web.Fail(err)
		}
		remember := identity.Request.Data["remember"] == true

		linked, err := k.LinkedSSO(r, identity)
		if err != nil {
			return web.Fail(err)
		}
		if linked != "" {
			return answerOrFail(k.AttemptSSO(r, identity, remember))
		}

		now := date.Now(r).UTC().Truncate(time.Second)
		id, err := db.Table("users").InsertGetID(r, db.Values{"name": "New", "email": *identity.Email, "email_verified_at": now, "created_at": now, "updated_at": now})
		if err != nil {
			return web.Fail(err)
		}
		created, err := db.Table("users").Where("id", "=", id).First[user](r)
		if err != nil {
			return web.Fail(err)
		}
		link, err := k.LinkNewAccount(r, &created, identity)
		if err != nil {
			return web.Fail(err)
		}
		alerts, err := k.SignInAs(r, &created, []keyring.Proved{keyring.ProvedAuthenticator(link)}, remember)
		if err != nil {
			return web.Fail(err)
		}

		return web.JSON(map[string]any{"signedUp": true, "alerts": alerts})
	})
	route.Post("/sign-in-as", func(r *web.Request) *web.Response {
		input, err := r.Bind[map[string]any]()
		if err != nil {
			return web.Fail(err)
		}
		found, err := db.Table("users").Where("id", "=", int64(input["user"].(float64))).First[user](r)
		if err != nil {
			return web.Fail(err)
		}
		proved := keyring.ProvedPassword()
		if link, ok := input["link"].(string); ok {
			proved = keyring.ProvedAuthenticator(link)
		}
		if _, err := keyring.From[user](r).SignInAs(r, &found, []keyring.Proved{proved}, false); err != nil {
			return web.Fail(err)
		}

		return web.JSON(map[string]any{"signedIn": true})
	})
	route.Post("/own/sso", func(r *web.Request) *web.Response {
		identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: "nobody-linked-this"}

		return answerOrFail(keyring.From[user](r).AttemptSSO(r, identity, false))
	})
	attempting(route)
}

// answerOrFail is a sign in's answer, or its refusal.
func answerOrFail(res *web.Response, err error) *web.Response {
	if err != nil {
		return web.Fail(err)
	}

	return res
}

// signUpAt goes through the sign-up routes as the account.
func signUpAt(t testing.TB, p *idp, b *laraveltest.Client, as account, query string) *webtest.Response {
	t.Helper()

	started := b.GetJSON("/sign-up/idp" + query).AssertOK()

	return b.GetJSON(p.signIn(started.JSON[map[string]any]()["url"].(string), as))
}

// signUpApp is an app with single sign-on and the routes above.
func signUpApp(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *idp) {
	t.Helper()

	client := newApp(t, quick(append([]func(cfg *keyring.Config){ssoOn}, configure...)...), webRoutes(signingUp))
	client.FreezeSecond()

	return client, newIdP(t, client)
}

func TestANewAccountIsSignedInWithWhatCreatingItProved(t *testing.T) {
	client, p := signUpApp(t)
	b := browser(client, "Browser 1")

	signUpAt(t, p, b, account{subject: "taylor", email: "taylor@example.test"}, "").AssertOK().
		AssertJSONPath("signedUp", true)
	if !signedIn(t, b) {
		t.Fatal("the new account wasn't signed in")
	}
	if got := signedInFactors(t, client); got != `{"factors":["sso"]}` {
		t.Errorf("signed_in's meta is %s", got)
	}

	// The link, as the PHP package's example stores it, and nothing
	// logged of its adding, as nothing is there.
	rows := ssoRows(t, client)
	if len(rows) != 1 || rows[0].Name != "IdP (taylor@example.test)" || rows[0].IsDefault ||
		rows[0].Meta == nil || *rows[0].Meta != `{"provider":"idp","issuer":"https:\/\/idp.example.test","subject":"taylor","email":"taylor@example.test"}` {
		t.Errorf("the link is %+v", rows)
	}
	for _, row := range events(t, client) {
		if row.Type == "authenticator_added" {
			t.Error("linking a new account logged authenticator_added")
		}
	}

	// It counts as a fresh verification: a sign-in method can be added
	// straight away.
	b.PostJSON("/user/authenticators/totp", map[string]any{}).AssertOK().AssertJSONPath("status", "enrollment-started")
}

func TestSomeoneWhoSignedUpAlreadySignsInThroughThePipeline(t *testing.T) {
	client, p := signUpApp(t)
	taylor := account{subject: "taylor", email: "taylor@example.test"}
	signUpAt(t, p, browser(client, "Browser 1"), taylor, "").AssertOK()
	b := browser(client, "Browser 2")

	signUpAt(t, p, b, taylor, "").AssertOK().
		AssertJSONPath("status", "authenticated").
		AssertJSONPath("alerts", []any{})
	if !signedIn(t, b) {
		t.Fatal("the second sign up didn't sign in")
	}

	// With a second factor it's asked for, as on Keyring's own callback.
	id, err := db.Table("users").Where("email", "=", "taylor@example.test").Value[int64](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}
	addTotp(t, client, id, 30)
	signUpAt(t, p, browser(client, "Browser 3"), taylor, "").AssertStatus(202).
		AssertJSONPath("status", "challenge")
}

func TestRememberMeCarriesOnFromTheSignUpAndASignInAlike(t *testing.T) {
	client, p := signUpApp(t)
	taylor := account{subject: "taylor", email: "taylor@example.test"}

	for i, query := range []string{"?remember=1", "?remember=1", ""} {
		b := browser(client, "Browser "+query)
		signUpAt(t, p, b, taylor, query).AssertOK()

		var current map[string]any
		for _, session := range b.GetJSON("/user/sessions").AssertOK().JSON[map[string][]map[string]any]()["sessions"] {
			if session["current"] == true {
				current = session
			}
		}
		if want := query != ""; current == nil || current["remembered"] != want {
			t.Errorf("sign up %d: the session is %v, want remembered %v", i, current, want)
		}
	}
}

// Only the user's own sign-in methods prove anything, as the Rust crate's
// audit has it: someone else's link, or a password the account hasn't
// got, signs nobody in.
func TestOnlyTheUsersOwnSignInMethodsCount(t *testing.T) {
	client, p := signUpApp(t)
	signUpAt(t, p, browser(client, "Browser 1"), account{subject: "taylor", email: "taylor@example.test"}, "").AssertOK()
	link := ssoRows(t, client)[0].ID
	newcomer, err := db.Table("users").Where("email", "=", "taylor@example.test").Value[int64](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}
	other := createUser(t, client, "other@example.test")
	b := browser(client, "Browser 2")

	b.PostJSON("/sign-in-as", map[string]any{"user": other, "link": link}).AssertStatus(500)
	b.PostJSON("/sign-in-as", map[string]any{"user": newcomer}).AssertStatus(500)
	if signedIn(t, b) {
		t.Fatal("something that wasn't the user's signed them in")
	}

	b.PostJSON("/sign-in-as", map[string]any{"user": newcomer, "link": link}).AssertOK()
	if !signedIn(t, b) {
		t.Error("their own link didn't sign them in")
	}
}

func TestThePasswordCountsForAUserWhoHasOne(t *testing.T) {
	client, _ := signUpApp(t)
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/sign-in-as", map[string]any{"user": id}).AssertOK()
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 1 {
		t.Errorf("the records are %+v", rows)
	}
}

func TestAnIdentityNobodyLinkedIsRefusedAsAWrongPassword(t *testing.T) {
	client, _ := signUpApp(t)

	browser(client, "Browser 1").PostJSON("/own/sso", map[string]any{}).AssertStatus(422).
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")
}

func TestAnIdentitySignsNobodyInWithSingleSignOnOff(t *testing.T) {
	client := newApp(t, quick(), webRoutes(signingUp))

	browser(client, "Browser 1").PostJSON("/own/sso", map[string]any{}).AssertStatus(404)
}

func TestLinkNewAccountOnlyLinksAnAccountWithNoSignInMethod(t *testing.T) {
	client, _ := signUpApp(t)
	k := keyring.From[user](client.Context())
	identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: "taylor"}

	// A password is a sign-in method.
	withPassword := createUser(t, client, "taylor@example.test")
	found, err := db.Table("users").Where("id", "=", withPassword).First[user](client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.LinkNewAccount(client.Context(), &found, identity); err == nil || !strings.Contains(err.Error(), "no sign-in method") {
		t.Errorf("linking an account with a password answered %v", err)
	}

	// An account at the provider someone linked already.
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	fresh, err := db.Table("users").InsertGetID(client.Context(), db.Values{"name": "New", "email": "new@example.test", "created_at": now, "updated_at": now})
	if err != nil {
		t.Fatal(err)
	}
	newcomer, err := db.Table("users").Where("id", "=", fresh).First[user](client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.LinkNewAccount(client.Context(), &newcomer, identity); err != nil {
		t.Fatal(err)
	}
	other := identity
	if _, err := k.LinkNewAccount(client.Context(), &found, other); err == nil {
		t.Error("an account at the provider was linked twice")
	}
	if rows := ssoRows(t, client); len(rows) != 1 {
		t.Errorf("%d links, want 1", len(rows))
	}
}

// A password changed while it signed in signs nobody in, from the
// application's own route as from Keyring's, as the Rust crate's audit has
// it.
func TestAPasswordChangedWhileItSignedInSignsNobodyIn(t *testing.T) {
	// Changes the password between the proof and the sign in, as a reset
	// from another browser that saved meanwhile would.
	changing := stepFuncR{name: "ChangePassword", handle: func(r *web.Request, c *keyring.StepContext[user]) error {
		hashed, err := hash.Make(r, "a new password entirely")
		if err != nil {
			return err
		}
		_, err = db.Table("users").Where("id", "=", c.User.ID).Update(r, db.Values{"password": hashed})

		return err
	}}
	client := newApp(t, quick().Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, changing)
	}), webRoutes(signingUp))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for _, path := range []string{"/own/password", "/login"} {
		b.PostJSON(path, map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(422).
			AssertJSONPath("errors.email.0", "These credentials do not match our records.")
		if signedIn(t, b) {
			t.Fatalf("%s signed in over a changed password", path)
		}
		for _, row := range sessionRows(t, client) {
			if row.RevokedAt == nil {
				t.Fatalf("%s left a live record", path)
			}
		}
		hashed, err := hash.Make(client.Context(), password)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Table("users").Where("email", "=", "taylor@example.test").Update(client.Context(), db.Values{"password": hashed}); err != nil {
			t.Fatal(err)
		}
	}
}

// stepFuncR is a step of a test's own that gets the request too.
type stepFuncR struct {
	name   string
	handle func(r *web.Request, c *keyring.StepContext[user]) error
}

func (s stepFuncR) Name() string { return s.name }

func (s stepFuncR) Handle(r *web.Request, c *keyring.StepContext[user]) error { return s.handle(r, c) }

// A browser is answered as Keyring's own routes answer it: a refusal goes
// back to the form with the error, a lockout too, a sign in on to where it
// was going, and a browser signed in already Home.
func TestABrowserIsAnsweredAsKeyringsOwnRoutesAnswerIt(t *testing.T) {
	client := newApp(t, quick(), webRoutes(signingUp))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	form := client.NewBrowser().WithHeader("User-Agent", "Browser 1").From("/partner").WithoutRedirects()

	for range 5 {
		form.Post("/own/password", url.Values{"email": {"taylor@example.test"}, "password": {wrong}}).
			AssertRedirectBackWithErrors("email")
	}
	form.Post("/own/password", url.Values{"email": {"taylor@example.test"}, "password": {password}}).
		AssertRedirectBackWithErrors("email").
		AssertSessionWhere("errors.default", func(errors []flashedError) bool {
			return len(errors) == 1 && strings.HasPrefix(errors[0].Messages[0], "Too many")
		})
	browser(client, "Browser 1").PostJSON("/own/password", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(429)

	client.Travel(2 * time.Minute)
	form.Post("/own/password", url.Values{"email": {"taylor@example.test"}, "password": {password}}).AssertRedirect(site("/dashboard"))
	form.Post("/own/password", url.Values{"email": {"taylor@example.test"}, "password": {password}}).AssertStatus(302)
}

// A sign in from the application's own route forgets one half done in the
// browser, as Keyring's own do.
func TestASignInOfTheAppsOwnForgetsTheOneHalfDone(t *testing.T) {
	client := newApp(t, quick(), webRoutes(signingUp))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/own/password", map[string]any{"email": "taylor@example.test", "password": wrong}).AssertStatus(422)

	if status := answer(b, "totp", code(client, 0)).Status; status < 300 {
		t.Errorf("the challenge answered %d after a new sign in began", status)
	}
	if signedIn(t, b) {
		t.Error("the half-done sign in finished")
	}
}
