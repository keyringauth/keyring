package keyring_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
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
	parallel(t)

	// The provider's sign ins never count as fresh, as the Rust crate's
	// test has it, so only the sign up itself can.
	client, p := signUpApp(t, func(cfg *keyring.Config) { cfg.SSO.Providers[0].Freshness = keyring.SSONever })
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
		rows[0].Meta == nil || !sameJSON(client.Context(), *rows[0].Meta, `{"provider":"idp","issuer":"https:\/\/idp.example.test","subject":"taylor","email":"taylor@example.test"}`) {
		t.Errorf("the link is %+v", rows)
	}
	for _, row := range events(t, client) {
		if row.Type == "authenticator_added" {
			t.Error("linking a new account logged authenticator_added")
		}
	}

	// It counts as a fresh verification, though the provider's sign ins
	// never do: a sign-in method can be added straight away.
	b.PostJSON("/user/authenticators/totp", map[string]any{}).AssertOK().AssertJSONPath("status", "enrollment-started")
}

func TestSomeoneWhoSignedUpAlreadySignsInThroughThePipeline(t *testing.T) {
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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
	parallel(t)

	client, _ := signUpApp(t)
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/sign-in-as", map[string]any{"user": id}).AssertOK()
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 1 {
		t.Errorf("the records are %+v", rows)
	}
}

func TestAnIdentityNobodyLinkedIsRefusedAsAWrongPassword(t *testing.T) {
	parallel(t)

	client, _ := signUpApp(t)

	browser(client, "Browser 1").PostJSON("/own/sso", map[string]any{}).AssertStatus(422).
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")
}

func TestAnIdentitySignsNobodyInWithSingleSignOnOff(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(signingUp))

	browser(client, "Browser 1").PostJSON("/own/sso", map[string]any{}).AssertStatus(404)
}

func TestLinkNewAccountOnlyLinksAnAccountWithNoSignInMethod(t *testing.T) {
	parallel(t)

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
	// Another new account, with no sign-in method either, so it's the
	// link that's refused.
	second := newUserWithoutPassword(t, client, "second@example.test")
	if _, err := k.LinkNewAccount(client.Context(), second, identity); err == nil || !strings.Contains(err.Error(), "linked already") {
		t.Errorf("linking an account at the provider twice answered %v", err)
	}
	if rows := ssoRows(t, client); len(rows) != 1 {
		t.Errorf("%d links, want 1", len(rows))
	}

	// No identity is refused, not a panic.
	if _, err := k.LinkNewAccount(client.Context(), second, nil); err == nil {
		t.Error("LinkNewAccount took a nil identity")
	}
	if _, err := k.LinkedSSO(client.Context(), nil); err == nil {
		t.Error("LinkedSSO took a nil identity")
	}
}

func TestANewAccountSignsUpWhileEmailedCodesSignIn(t *testing.T) {
	parallel(t)

	// Every user has the emailed code while codes sign in, without adding
	// it, so a new account isn't refused for it, with passwords or without,
	// as the PHP package's example links it.
	for name, configure := range map[string]func(cfg *keyring.Config){
		"beside a password": signingInByEmailToo,
		"without passwords": passwordsOff,
	} {
		t.Run(name, func(t *testing.T) {
			client, p := signUpApp(t, configure)
			b := browser(client, "Browser 1")

			signUpAt(t, p, b, account{subject: "taylor", email: "taylor@example.test"}, "").AssertOK().
				AssertJSONPath("signedUp", true)
			if !signedIn(t, b) {
				t.Fatal("the new account wasn't signed in")
			}
			if rows := ssoRows(t, client); len(rows) != 1 {
				t.Errorf("%d links, want 1", len(rows))
			}

			// Signed up already, it signs in through the pipeline.
			signUpAt(t, p, browser(client, "Browser 2"), account{subject: "taylor", email: "taylor@example.test"}, "").AssertOK().
				AssertJSONPath("status", "authenticated")
		})
	}
}

func TestLinkNewAccountStillRefusesAUserWhoIsntNewWhileEmailedCodesSignIn(t *testing.T) {
	parallel(t)

	// The emailed code doesn't count, but everything else does. A user who
	// signed in before isn't new either, even with nothing else stored.
	for name, configure := range map[string]func(cfg *keyring.Config){
		"beside a password": signingInByEmailToo,
		"without passwords": passwordsOff,
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := signUpApp(t, configure)
			k := keyring.From[user](client.Context())
			refused := func(what string, u *user, subject string) {
				t.Helper()
				identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: subject}
				if _, err := k.LinkNewAccount(client.Context(), u, identity); err == nil || !strings.Contains(err.Error(), "no sign-in method") {
					t.Errorf("linking %s answered %v", what, err)
				}
			}

			withTotp := newUserWithoutPassword(t, client, "totp@example.test")
			addTotp(t, client, withTotp.ID, 0)
			refused("a user with an authenticator app", withTotp, "totp")

			withPasskey := newUserWithoutPassword(t, client, "passkey@example.test")
			storeAuthenticator(t, client, withPasskey.ID, "passkey")
			refused("a user with a passkey", withPasskey, "passkey")

			withSession := newUserWithoutPassword(t, client, "session@example.test")
			now := date.Now(client.Context()).Unix()
			if err := db.Table("keyring_sessions").Insert(client.Context(), db.Values{
				"id": strings.ToLower(str.ULID()), "user_id": strconv.FormatInt(withSession.ID, 10), "user_type": k.Config().SessionUserType,
				"guard": "web", "authenticated_at": now, "last_activity_at": now, "expires_at": now + 3600, "revoked_at": now,
			}); err != nil {
				t.Fatal(err)
			}
			refused("a user with a session record, ended or not", withSession, "session")

			withDevice := newUserWithoutPassword(t, client, "device@example.test")
			at := date.Now(client.Context()).UTC().Truncate(time.Second)
			if err := db.Table("keyring_devices").Insert(client.Context(), db.Values{
				"id": strings.ToLower(str.ULID()), "authenticatable_type": k.Config().AuthenticatableType, "authenticatable_id": withDevice.ID,
				"token_hash": strings.Repeat("a", 64), "first_seen_at": at, "last_seen_at": at, "created_at": at, "updated_at": at,
			}); err != nil {
				t.Fatal(err)
			}
			refused("a user with a device", withDevice, "device")

			if rows := ssoRows(t, client); len(rows) != 0 {
				t.Errorf("%d links, want none", len(rows))
			}
		})
	}
}

func TestAStoredEmailCodeDoesntStopTheLinkWhileCodesSignIn(t *testing.T) {
	parallel(t)

	// Saved while codes were a step after the password. While they sign
	// in, Keyring leaves it aside.
	client, _ := signUpApp(t, passwordsOff)
	k := keyring.From[user](client.Context())
	newcomer := newUserWithoutPassword(t, client, "taylor@example.test")
	storeAuthenticator(t, client, newcomer.ID, "email-code")

	identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: "taylor"}
	if _, err := k.LinkNewAccount(client.Context(), newcomer, identity); err != nil {
		t.Fatal(err)
	}
}

func TestLinkNewAccountReadsThePasswordAsStoredNow(t *testing.T) {
	parallel(t)

	client, _ := signUpApp(t, signingInByEmailToo)
	k := keyring.From[user](client.Context())

	// Loaded before a password was saved: the stored one counts.
	loaded := newUserWithoutPassword(t, client, "taylor@example.test")
	hashed, err := hash.Make(client.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", loaded.ID).Update(client.Context(), db.Values{"password": hashed}); err != nil {
		t.Fatal(err)
	}
	identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: "taylor"}
	if _, err := k.LinkNewAccount(client.Context(), loaded, identity); err == nil || !strings.Contains(err.Error(), "no sign-in method") {
		t.Errorf("linking a user whose password was saved since they were loaded answered %v", err)
	}
}

func TestLinkNewAccountCountsAPasswordTheAppTurnsOff(t *testing.T) {
	parallel(t)

	// Saying yes again would bring it back, so it still counts.
	k := quick(ssoOn, signingInByEmailToo).AllowPasswordsWhen(func(_ context.Context, u *user) bool {
		return u.Email != "keyless@example.test"
	})
	client := newApp(t, k, webRoutes(signingUp))
	id := createUser(t, client, "keyless@example.test")
	found, err := db.Table("users").Where("id", "=", id).First[user](client.Context())
	if err != nil {
		t.Fatal(err)
	}

	identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: "keyless"}
	if _, err := keyring.From[user](client.Context()).LinkNewAccount(client.Context(), &found, identity); err == nil || !strings.Contains(err.Error(), "no sign-in method") {
		t.Errorf("linking a user with a password the app turns off answered %v", err)
	}
}

func TestLinkNewAccountCountsASessionUnderAnotherConnectionsName(t *testing.T) {
	parallel(t)

	// The PHP side may write the same table under another connection's
	// name, as ensureOneUserType allows for.
	client, _ := signUpApp(t, signingInByEmailToo)
	k := keyring.From[user](client.Context())
	newcomer := newUserWithoutPassword(t, client, "elsewhere@example.test")
	kind := k.Config().SessionUserType
	now := date.Now(client.Context()).Unix()
	if err := db.Table("keyring_sessions").Insert(client.Context(), db.Values{
		"id": strings.ToLower(str.ULID()), "user_id": strconv.FormatInt(newcomer.ID, 10), "user_type": "elsewhere:" + kind[strings.LastIndex(kind, ":")+1:],
		"guard": "web", "authenticated_at": now, "last_activity_at": now, "expires_at": now + 3600, "revoked_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: "elsewhere"}
	if _, err := k.LinkNewAccount(client.Context(), newcomer, identity); err == nil || !strings.Contains(err.Error(), "no sign-in method") {
		t.Errorf("linking a user with a session under another connection's name answered %v", err)
	}
}

func TestLinkNewAccountRefusesAUserWhoSignedInBefore(t *testing.T) {
	parallel(t)

	// Signed in with a password, which then went: nothing is stored, but
	// the session record is.
	client, _ := signUpApp(t, signingInByEmailToo)
	k := keyring.From[user](client.Context())
	id := createUser(t, client, "taylor@example.test")
	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	found, err := db.Table("users").Where("id", "=", id).First[user](client.Context())
	if err != nil {
		t.Fatal(err)
	}

	identity := &keyring.Identity{Provider: "idp", Issuer: idpIssuer, Subject: "taylor"}
	if _, err := k.LinkNewAccount(client.Context(), &found, identity); err == nil || !strings.Contains(err.Error(), "no sign-in method") {
		t.Errorf("linking a user who signed in before answered %v", err)
	}
}

// storeAuthenticator gives the user a confirmed authenticator of the
// factor, added now.
func storeAuthenticator(t testing.TB, client *laraveltest.Client, id int64, factor string) {
	t.Helper()

	at := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": strings.ToLower(str.ULID()), "authenticatable_type": keyring.From[user](client.Context()).Config().AuthenticatableType, "authenticatable_id": id,
		"factor": factor, "name": factor, "secret": "encrypted", "meta": `{}`, "credential_id": strings.ToLower(str.ULID()),
		"confirmed_at": at, "created_at": at, "updated_at": at,
	}); err != nil {
		t.Fatal(err)
	}
}

// newUserWithoutPassword is a user with no sign-in method at all, as a
// sign-up route creates one.
func newUserWithoutPassword(t testing.TB, client *laraveltest.Client, email string) *user {
	t.Helper()

	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(client.Context(), db.Values{"name": "New", "email": email, "email_verified_at": now, "created_at": now, "updated_at": now})
	if err != nil {
		t.Fatal(err)
	}
	created, err := db.Table("users").Where("id", "=", id).First[user](client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return &created
}

// A password changed while it signed in signs nobody in, from the
// application's own route as from Keyring's, as the Rust crate's audit has
// it.
func TestAPasswordChangedWhileItSignedInSignsNobodyIn(t *testing.T) {
	parallel(t)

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
	parallel(t)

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
	parallel(t)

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

// A sign-in method of a factor the application has turned off proves
// nothing, as the PHP package throws UnknownFactor: a passkey with
// passkeys off signs nobody in.
func TestSignInAsRefusesAFactorTheAppDoesntHave(t *testing.T) {
	parallel(t)

	for _, passkeys := range []bool{true, false} {
		t.Run(fmt.Sprintf("passkeys %v", passkeys), func(t *testing.T) {
			client, _ := signUpApp(t, func(cfg *keyring.Config) { cfg.Factors.Passkeys = passkeys })
			newcomer := newUserWithoutPassword(t, client, "taylor@example.test")
			key := newPasskey(t).add(t, client, newcomer.ID, nil)
			b := browser(client, "Browser 1")

			res := b.PostJSON("/sign-in-as", map[string]any{"user": newcomer.ID, "link": key})
			if passkeys {
				res.AssertOK()
				if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 2 {
					t.Errorf("the records are %+v", rows)
				}

				return
			}
			res.AssertStatus(500)
			if signedIn(t, b) {
				t.Error("a passkey signed in with passkeys off")
			}
			if rows := sessionRows(t, client); len(rows) != 0 {
				t.Errorf("the records are %+v", rows)
			}
		})
	}
}

// A user the application keeps out is refused as a wrong password, and
// whoever was signed in on the browser stays so.
func TestSignInAsRefusesAUserWhoMayNotSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn).AllowSignInWhen(notBanned), webRoutes(signingUp))
	client.FreezeSecond()
	refused := createUser(t, client, "taylor@example.test")
	other := createUser(t, client, "other@example.test")
	ban(t, client)
	b := browser(client, "Browser 1")
	signIn(b, "other@example.test", password).AssertOK()

	b.PostJSON("/sign-in-as", map[string]any{"user": refused}).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	if !signedIn(t, b) {
		t.Fatal("the browser was signed out")
	}
	var live []sessionRow
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			live = append(live, row)
		}
	}
	if len(live) != 1 || live[0].UserID != itoa(other) {
		t.Errorf("the live records are %+v", live)
	}
}

func TestRiskRefusesASignInFromTheAppsOwnRouteAsAWrongPasswordWouldBe(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn).RiskSignals(found{signal: "critical", score: 90}), webRoutes(signingUp))
	client.FreezeSecond()
	p := newIdP(t, client)
	taylor := account{subject: "taylor", email: "taylor@example.test"}

	// A new account isn't assessed: nothing outside the pipeline is.
	signUpAt(t, p, browser(client, "Browser 1"), taylor, "").AssertOK().AssertJSONPath("signedUp", true)

	b := browser(client, "Browser 2")
	signUpAt(t, p, b, taylor, "").AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")
	if signedIn(t, b) {
		t.Error("a sign in risk denied went through")
	}
	if denied := loggedOf(t, client, "risk_denied"); len(denied) != 1 {
		t.Errorf("risk_denied was logged %d times, want once", len(denied))
	}
}

func TestAPasskeySignsInFromARouteOfTheAppsOwn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(signingUp))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	b.PostJSON("/own/passkey", map[string]any{"credential": key.assert(t, loginOptions(t, b))}).AssertOK().
		AssertJSONPath("status", "authenticated")
	if !signedIn(t, b) {
		t.Fatal("the passkey didn't sign in")
	}
	if got := signedInFactors(t, client); got != `{"factors":["passkey"]}` {
		t.Errorf("signed_in's meta is %s", got)
	}
}

// A passkey taken off the account while it signed in signs nobody in, as
// the Rust crate's audit has it.
func TestAPasskeyTakenOffWhileItSignedInSignsNobodyIn(t *testing.T) {
	parallel(t)

	takingOff := stepFuncR{name: "TakeOffPasskeys", handle: func(r *web.Request, c *keyring.StepContext[user]) error {
		if c.Factor != "passkey" {
			return nil
		}
		_, err := db.Table("keyring_authenticators").Where("factor", "=", "passkey").Delete(r)

		return err
	}}
	client := newApp(t, quick().Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.After(keyring.StepResolveDevice, takingOff)
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")
	if signedIn(t, b) {
		t.Fatal("a passkey taken off signed in")
	}
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil {
			t.Fatal("a live record was left")
		}
	}
}

func TestABrowserWithASecondFactorToProveGoesOnToTheChallenge(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(signingUp))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	form := client.NewBrowser().WithHeader("User-Agent", "Browser 1").From("/partner").WithoutRedirects()

	form.Post("/own/password", url.Values{"email": {"taylor@example.test"}, "password": {password}}).
		AssertRedirect(site("/login/challenge"))
	if signedIn(t, form) {
		t.Error("the password alone signed in a user with a second factor")
	}
}

// LinkedSSO finds a link whoever it's for, as the PHP package's
// SingleSignOn::linked(), so the sign-up route signs in rather than making
// an account, and the sign in finds nobody of this type.
func TestAnAccountAnotherUserTypeLinkedIsTakenAndSignsNobodyIn(t *testing.T) {
	parallel(t)

	client, p := signUpApp(t)
	sum := sha256.Sum256([]byte(idpIssuer + "\x00taylor"))
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": "01jtakenbyanadmin000000000", "authenticatable_type": `App\Models\Admin`, "authenticatable_id": 1,
		"factor": "sso", "name": "IdP", "credential_id": "sso:" + hexOf(sum[:]),
		"confirmed_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	signUpAt(t, p, b, account{subject: "taylor", email: "taylor@example.test"}, "").AssertUnprocessable()
	if signedIn(t, b) {
		t.Error("another type's link signed someone in")
	}
	if made, err := db.Table("users").Count(client.Context()); err != nil || made != 0 {
		t.Errorf("%d users were made (%v)", made, err)
	}
}
