package keyring_test

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/session"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Bearer session tokens (Features.BearerTokens), as the PHP package's
// BearerTokensTest has them: a client that keeps no cookies asks for a
// token with "Keyring-Session: bearer", sends it back as "Authorization:
// Bearer", and keeps each new one Keyring-Session-Token gives it.

// bearing is Keyring with bearer tokens on.
func bearing(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Features.BearerTokens = true
	}}, configure...)...)
}

// bearerClient is a client that carries its session in a header.
type bearerClient struct {
	t      testing.TB
	client *laraveltest.Client
	token  string
}

// newBearer is a bearer client of its own, with no token yet.
func newBearer(t testing.TB, client *laraveltest.Client, agent string) *bearerClient {
	return &bearerClient{t: t, client: browser(client, agent)}
}

// sending is the client as its next request goes: with its token, or
// asking for one.
func (b *bearerClient) sending() *laraveltest.Client {
	if b.token == "" {
		return b.client.WithHeader("Keyring-Session", "bearer")
	}

	return b.client.WithToken(b.token)
}

// keep keeps the token res gave, if it gave one.
func (b *bearerClient) keep(res *webtest.Response) *webtest.Response {
	if issued := res.Header.Get("Keyring-Session-Token"); issued != "" {
		b.token = issued
	}

	return res
}

func (b *bearerClient) get(path string) *webtest.Response {
	return b.keep(b.sending().GetJSON(path))
}

func (b *bearerClient) post(path string, body any) *webtest.Response {
	return b.keep(b.sending().PostJSON(path, body))
}

func (b *bearerClient) delete(path string) *webtest.Response {
	return b.keep(b.sending().DeleteJSON(path))
}

// signIn signs the client in with the test password.
func (b *bearerClient) signIn(email string, remember bool) *webtest.Response {
	return b.post("/login", map[string]any{"email": email, "password": password, "remember": remember})
}

// assertNoSessionCookies checks res set none of the cookies a bearer answer
// never sets.
func assertNoSessionCookies(t testing.TB, client *laraveltest.Client, res *webtest.Response) {
	t.Helper()

	for _, name := range []string{sessionCookie(client), "XSRF-TOKEN", "remember_web", "remembered_session"} {
		if set := res.Cookie(name); set != nil {
			t.Errorf("the answer set the %s cookie", name)
		}
	}
}

func TestBearerTokenIsIssuedOnTheFirstRequestAndNotAgainWhileTheIDStays(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	b := newBearer(t, client, "App")

	res := b.get("/user/sessions").AssertStatus(401)
	if b.token == "" {
		t.Fatal("the first request was given no token")
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store, private" {
		t.Errorf("Cache-Control is %q", got)
	}
	assertNoSessionCookies(t, client, res)

	if again := b.get("/user/sessions").AssertStatus(401); again.Header.Get("Keyring-Session-Token") != "" {
		t.Error("a request whose session kept its ID was given a token")
	}
}

func TestBearerTokenIsIssuedOnSignInAndSignsTheRequestIn(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	b := newBearer(t, client, "App")
	b.get("/user/sessions").AssertStatus(401)
	guest := b.token

	b.signIn("taylor@example.test", false).AssertOK()
	if b.token == guest {
		t.Fatal("signing in gave no new token")
	}
	b.get("/user/sessions").AssertOK()

	// The guest's token names the session the sign in moved on from.
	(&bearerClient{t: t, client: browser(client, "App"), token: guest}).get("/user/sessions").AssertStatus(401)
}

func TestBearerTokenInTheQueryStringIsIgnored(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	b := newBearer(t, client, "App")
	b.signIn("taylor@example.test", false).AssertOK()

	res := browser(client, "App").GetJSON("/user/sessions?token=" + b.token + "&access_token=" + b.token + "&bearer=" + b.token)
	res.AssertStatus(401)
	if res.Header.Get("Keyring-Session-Token") != "" {
		t.Error("a request with no bearer header was given a token")
	}
}

func TestBearerTokenThatIsntOneStartsAFreshSession(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	signedIn := newBearer(t, client, "App")
	signedIn.signIn("taylor@example.test", false).AssertOK()
	encrypter, err := crypt.From(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	id := session.NewID()
	another, err := crypt.New(crypt.GenerateKey(encrypter.Cipher()), encrypter.Cipher())
	if err != nil {
		t.Fatal(err)
	}

	key := encrypter.Keys()[0]
	for name, token := range map[string]string{
		"garbage":            "not-a-token",
		"the ID unencrypted": id,
		"the ID encrypted":   encrypter.EncryptString(id),
		// What the application encrypts for anyone who asks, shaped as an
		// earlier token was, mustn't fix a client to a chosen session.
		"an app-encrypted keyring-bearer|<id>":   encrypter.EncryptString("keyring-bearer|" + id),
		"a mac for another purpose":              encrypter.EncryptString(keyedHashOf(t, key, "session-handles", id) + "|" + id),
		"a mac under another key":                encrypter.EncryptString(keyedHashOf(t, another.Keys()[0], "bearer-tokens", id) + "|" + id),
		"a mac for another ID":                   encrypter.EncryptString(keyedHashOf(t, key, "bearer-tokens", session.NewID()) + "|" + id),
		"a signed value that isn't a session ID": encrypter.EncryptString(keyedHashOf(t, key, "bearer-tokens", "../../etc/passwd") + "|../../etc/passwd"),
		"tampered with":                          signedIn.token[:len(signedIn.token)-4] + "AAA=",
		"another encrypter's":                    mustIssue(t, another, id),
	} {
		t.Run(name, func(t *testing.T) {
			// Asking for a token: a new session, with one of its own.
			b := &bearerClient{t: t, client: browser(client, "App").WithHeader("Keyring-Session", "bearer"), token: token}
			res := b.get("/user/sessions").AssertStatus(401)
			if b.token == token {
				t.Error("a token that isn't one wasn't replaced")
			}
			assertNoSessionCookies(t, client, res)

			// Not asking: a cookie request with no cookie, given no token.
			res = browser(client, "App").WithToken(token).GetJSON("/user/sessions").AssertStatus(401)
			if res.Header.Get("Keyring-Session-Token") != "" {
				t.Error("a request with a token that isn't one, not asking for one, was given a token")
			}
		})
	}
}

// foreignTokens are Authorization headers that hold no token of the
// application's: another package's, a gateway's, or one made to look like
// the application's.
func foreignTokens(t testing.TB, client *laraveltest.Client) map[string]string {
	t.Helper()

	encrypter := encrypterOf(t, client)
	id := session.NewID()

	return map[string]string{
		"garbage":                         "not-a-token",
		"a Sanctum token":                 "1|" + strings.Repeat("a", 40),
		"a JWT":                           "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
		"something else the app encrypts": encrypter.EncryptString(id),
		"a session ID with a forged mac":  encrypter.EncryptString(strings.Repeat("0", 64) + "|" + id),
	}
}

// withOriginOnly checks CSRF with ValidateCSRFToken{OriginOnly: true}.
var withOriginOnly = laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
	before := options.Middleware
	options.Middleware = func(m *laravel.Middleware, cfg *config.Config) {
		if before != nil {
			before(m, cfg)
		}
		m.Web.Replace(middleware.ValidateCSRFToken{OriginOnly: true})
	}
})

func TestForeignAuthorizationHeaderLeavesTheRequestToItsCookies(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	cookies := browser(client, "Browser")
	signIn(cookies, "taylor@example.test", password).AssertOK()

	for name, token := range foreignTokens(t, client) {
		t.Run(name, func(t *testing.T) {
			res := cookies.WithToken(token).GetJSON("/user/sessions").AssertOK()
			if res.Header.Get("Keyring-Session-Token") != "" {
				t.Error("a cookie request was given a token")
			}
			if res.Cookie(sessionCookie(client)) == nil {
				t.Error("the answer set no session cookie")
			}

			// The CSRF check is a cookie request's.
			assertCSRFMismatch(cookies.WithToken(token).WithHeader("Sec-Fetch-Site", "cross-site").PostJSON("/logout", map[string]any{}))
			if !signedIn(t, cookies) {
				t.Error("the cookie's session was signed out")
			}
		})
	}
}

func TestForeignTokenThatAsksForOneGetsANewSessionNotTheCookies(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	cookies := browser(client, "Browser")
	signIn(cookies, "taylor@example.test", password).AssertOK()

	for name, token := range foreignTokens(t, client) {
		t.Run(name, func(t *testing.T) {
			res := cookies.WithToken(token).WithHeader("Keyring-Session", "bearer").GetJSON("/user/sessions").AssertStatus(401)
			if res.Header.Get("Keyring-Session-Token") == "" {
				t.Error("a request that asked for a token was given none")
			}
			assertNoSessionCookies(t, client, res)
		})
	}
	if !signedIn(t, cookies) {
		t.Error("the cookie's session was signed out")
	}
}

func TestEndedBearerTokenIsSignedOutWhateverCookieComesWithIt(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	b := newBearer(t, client, "App")
	b.signIn("taylor@example.test", false).AssertOK()
	elsewhere := browser(client, "Elsewhere")
	signIn(elsewhere, "taylor@example.test", password).AssertOK()
	elsewhere.DeleteJSON("/user/sessions").AssertOK()
	other := browser(client, "Browser")
	signIn(other, "other@example.test", password).AssertOK()

	// Only the ended token, and someone else's signed-in cookie.
	res := other.WithToken(b.token).GetJSON("/user/sessions").AssertStatus(401).AssertJSONPath("status", "signed-out")
	if res.Header.Get("Keyring-Session-Token") == "" {
		t.Error("the signed-out client was given no token")
	}
	assertNoSessionCookies(t, client, res)
	if !signedIn(t, other) {
		t.Error("the cookie's session was signed out")
	}
}

func TestOriginOnlyCSRFLetsBearerRequestsThrough(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing(), withOriginOnly)
	createUser(t, client, "taylor@example.test")

	// From another site: asking for a token, then with it.
	b := newBearer(t, client, "App")
	b.client = b.client.WithHeader("Sec-Fetch-Site", "cross-site")
	b.signIn("taylor@example.test", false).AssertOK()
	b.get("/user/sessions").AssertOK()
	b.post("/logout", map[string]any{}).AssertSuccessful()
}

func TestOriginOnlyCSRFStillRefusesCookieRequests(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing(), withOriginOnly)
	createUser(t, client, "taylor@example.test")
	cookies := browser(client, "Browser")
	signIn(cookies, "taylor@example.test", password).AssertOK()

	cookies.WithHeader("Sec-Fetch-Site", "cross-site").PostJSON("/logout", map[string]any{}).AssertStatus(403)

	// Nor with a forged or foreign token alongside the cookie.
	for name, token := range foreignTokens(t, client) {
		t.Run(name, func(t *testing.T) {
			cookies.WithToken(token).WithHeader("Sec-Fetch-Site", "cross-site").PostJSON("/logout", map[string]any{}).AssertStatus(403)
		})
	}

	if !signedIn(t, cookies) {
		t.Error("the cookie's session was signed out")
	}
	cookies.PostJSON("/logout", map[string]any{}).AssertSuccessful()
}

// keyedHashOf is the module's keyed hash: HMAC-SHA256 in hex, keyed with
// HKDF-SHA256 of key for the purpose, as the PHP package's KeyedHash.
func keyedHashOf(t testing.TB, key []byte, purpose, value string) string {
	t.Helper()

	derived, err := hkdf.Key(sha256.New, key, nil, "keyring:"+purpose, 32)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, derived)
	mac.Write([]byte(value))

	return hex.EncodeToString(mac.Sum(nil))
}

// mustIssue is the token encrypter would issue for id.
func mustIssue(t testing.TB, encrypter *crypt.Encrypter, id string) string {
	t.Helper()

	token, err := keyring.IssueBearerForTest(encrypter, id)
	if err != nil {
		t.Fatal(err)
	}

	return token
}

func TestBearerTokenIsTheSignedIDAndKeepsWorkingAfterTheKeyRotates(t *testing.T) {
	parallel(t)

	old := crypt.GenerateKey(crypt.AES256CBC)
	before, err := crypt.New(old, crypt.AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	id := session.NewID()
	token := mustIssue(t, before, id)

	plain, err := before.DecryptString(token)
	if err != nil || plain != keyedHashOf(t, before.Keys()[0], "bearer-tokens", id)+"|"+id {
		t.Errorf("the token is %q, want <mac>|<id>", plain)
	}

	rotated, err := crypt.New(crypt.GenerateKey(crypt.AES256CBC), crypt.AES256CBC, old)
	if err != nil {
		t.Fatal(err)
	}
	if got := keyring.BearerSessionIDForTest(rotated, token); got != id {
		t.Errorf("after the key rotated, the token names %q, want %q", got, id)
	}

	dropped, err := crypt.New(crypt.GenerateKey(crypt.AES256CBC), crypt.AES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	if got := keyring.BearerSessionIDForTest(dropped, token); got != "" {
		t.Errorf("once the old key is gone, the token still names %q", got)
	}
}

func TestBearerRequestIsntSignedInByRememberMeCookies(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser")
	res := b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "remember": true})
	res.AssertOK()

	// Only the "remember me" pair, which signs a cookie request back in.
	remembered := browser(client, "Browser")
	for _, name := range []string{"remember_web", "remembered_session"} {
		set := res.Cookie(name)
		if set == nil {
			t.Fatalf("the sign in set no %s cookie", name)
		}
		remembered.SetCookie(set.Name, cookie.Encrypt(encrypterOf(t, client), set.Name, set.Value))
	}

	(&bearerClient{t: t, client: remembered}).get("/user/sessions").AssertStatus(401)
	remembered.GetJSON("/user/sessions").AssertOK()
}

func TestBearerTokenWinsOverTheSessionCookie(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	cookies := browser(client, "Browser")
	signIn(cookies, "taylor@example.test", password).AssertOK()

	// Asking for a token with a signed-in cookie: the cookie is ignored.
	b := &bearerClient{t: t, client: cookies}
	b.get("/user/sessions").AssertStatus(401)
	if b.token == "" {
		t.Fatal("no token was given")
	}

	// And with a token, too.
	b.get("/user/sessions").AssertStatus(401)

	// The cookie still signs the browser in without one.
	if !signedIn(t, cookies) {
		t.Error("the cookie's session was signed out")
	}
}

func TestBearerRequestsNeedNoCSRFToken(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")

	b := newBearer(t, client, "App")
	b.client = b.client.WithHeader("Sec-Fetch-Site", "cross-site")
	b.signIn("taylor@example.test", false).AssertOK()
	b.get("/user/sessions").AssertOK()
	b.post("/logout", map[string]any{}).AssertSuccessful()

	// A cookie session's still does.
	cookies := browser(client, "Browser").WithHeader("Sec-Fetch-Site", "cross-site")
	cookies.GetJSON("/user/sessions")
	assertCSRFMismatch(signIn(cookies, "taylor@example.test", password))
}

func TestBearerAnswersSetNoSessionCookiesEvenRemembered(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing(func(cfg *keyring.Config) { cfg.Features.Devices = true }))
	createUser(t, client, "taylor@example.test")
	b := newBearer(t, client, "App")

	res := b.signIn("taylor@example.test", true).AssertOK()
	assertNoSessionCookies(t, client, res)
	if res.Cookie("known_device") == nil {
		t.Error("the device cookie wasn't set")
	}
	if rows := sessionRows(t, client); len(rows) != 1 || !rows[0].Remembered {
		t.Errorf("the sign in left %+v, want one remembered record", rows)
	}
	assertNoSessionCookies(t, client, b.get("/user/sessions").AssertOK())
}

func TestBearerSignOutKillsTheOldToken(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	b := newBearer(t, client, "App")
	b.signIn("taylor@example.test", false).AssertOK()
	old := b.token

	b.post("/logout", map[string]any{}).AssertSuccessful()
	if b.token == old {
		t.Fatal("signing out gave no new token")
	}
	b.get("/user/sessions").AssertStatus(401)
	(&bearerClient{t: t, client: browser(client, "App"), token: old}).get("/user/sessions").AssertStatus(401)
	if open := openRecords(t, client); len(open) != 0 {
		t.Errorf("signing out left %d records open", len(open))
	}
}

func TestBearerSessionIsEndedBySigningOutEverywhereElse(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	phone := newBearer(t, client, "Phone")
	phone.signIn("taylor@example.test", false).AssertOK()
	b := newBearer(t, client, "App")
	b.signIn("taylor@example.test", false).AssertOK()
	before := b.token

	b.delete("/user/sessions").AssertOK()
	if b.token == before {
		t.Error("signing out everywhere else gave this session no new token")
	}
	b.get("/user/sessions").AssertOK()
	phone.get("/user/sessions").AssertStatus(401).AssertJSONPath("status", "signed-out")
}

func TestBearerSessionTakesTheSessionLockOnItsID(t *testing.T) {
	var running, overlapped atomic.Int32
	slow := func(r *web.Request) *web.Response {
		if running.Add(1) > 1 {
			overlapped.Store(1)
		}
		time.Sleep(100 * time.Millisecond)
		running.Add(-1)

		return web.NoContent()
	}
	client := newApp(t, bearing(), webRoutes(func(route *routing.Router) {
		route.Post("/blocking", slow).Middleware(keyring.BlockSession{})
	}))
	b := newBearer(t, client, "App")
	b.post("/blocking", nil).AssertNoContent()

	done := make(chan struct{})
	for range 2 {
		go func() {
			b.client.WithToken(b.token).PostJSON("/blocking", nil).AssertNoContent()
			done <- struct{}{}
		}()
	}
	<-done
	<-done
	if overlapped.Load() == 1 {
		t.Error("two requests with one token ran at once on a route that blocks")
	}
}

func TestBearerRequestsCantStartImpersonating(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) { cfg.Features.BearerTokens = true }))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, admin, 30)

	b := newBearer(t, client, "Admin's app")
	b.post("/admin-in?totp="+app, map[string]any{}).AssertNoContent()
	b.post("/impersonate/"+itoa(taylor), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{
		"status": "impersonation-refused", "message": "You can't sign in as that user.",
	})
	if refused := metaOfType(t, client, admin, "impersonation_refused"); len(refused) != 1 || refused[0]["reason"] != string(keyring.RefusalBearer) {
		t.Errorf("the admin's log has %v", refused)
	}
}

func TestBearerRequestsAreRefusedBeforeAnyStepUp(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) { cfg.Features.BearerTokens = true }))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, admin, 30)

	b := newBearer(t, client, "Admin's app")
	b.post("/admin-in?totp="+app, map[string]any{}).AssertNoContent()
	cookies := browser(client, "Admin's browser")
	cookies.PostJSON("/admin-in?totp="+app, map[string]any{}).AssertNoContent()

	// Neither proved anything recently: the cookie session is asked to
	// confirm, and the bearer one refused straight away, on Keyring's route
	// and through k.Impersonate.
	client.Travel(stale)
	assertConfirmRequired(t, cookies.PostJSON("/impersonate/"+itoa(taylor), map[string]any{}))
	b.post("/impersonate/"+itoa(taylor), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{
		"status": "impersonation-refused", "message": "You can't sign in as that user.",
	})
	b.post("/own/impersonate/"+itoa(taylor), map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{"refused": keyring.RefusalBearer})
	refused := metaOfType(t, client, admin, "impersonation_refused")
	if len(refused) != 2 || refused[0]["reason"] != string(keyring.RefusalBearer) || refused[1]["reason"] != string(keyring.RefusalBearer) {
		t.Errorf("the admin's log has %v", refused)
	}
}

func TestBearerRequestsAreRefusedBeforeASecondFactorIsAskedFor(t *testing.T) {
	parallel(t)

	client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) { cfg.Features.BearerTokens = true }))
	admin := createUser(t, client, "admin@example.test")
	named(t, client, admin, "Admin Ada")
	taylor := createUser(t, client, "taylor@example.test")

	// The password alone: a cookie session would be told to add a second
	// factor first.
	b := newBearer(t, client, "Admin's app")
	b.signIn("admin@example.test", false).AssertOK()
	b.post("/impersonate/"+itoa(taylor), map[string]any{}).AssertForbidden().AssertJSONPath("status", "impersonation-refused")
	if refused := metaOfType(t, client, admin, "impersonation_refused"); len(refused) != 1 || refused[0]["reason"] != string(keyring.RefusalBearer) {
		t.Errorf("the admin's log has %v", refused)
	}
}

func TestBearerTokensRefuseTheCookieSessionDriver(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))

	res := newBearer(t, client, "App").get("/user/sessions").AssertStatus(500)
	if res.Cause == nil || !strings.Contains(res.Cause.Error(), "server-side") {
		t.Errorf("the request failed with %v", res.Cause)
	}
}

func TestBearerTokensRefuseTheCookieSessionDriverForATokenOfTheApps(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))
	token := mustIssue(t, encrypterOf(t, client), session.NewID())

	res := browser(client, "App").WithToken(token).GetJSON("/user/sessions").AssertStatus(500)
	if res.Cause == nil || !strings.Contains(res.Cause.Error(), "server-side") {
		t.Errorf("the request failed with %v", res.Cause)
	}
}

func TestBearerTokensLeaveAForeignTokenOnTheCookieSessionDriverToTheCookies(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing(), laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"}))

	for name, token := range foreignTokens(t, client) {
		t.Run(name, func(t *testing.T) {
			res := browser(client, "App").WithToken(token).GetJSON("/user/sessions").AssertStatus(401)
			if res.Header.Get("Keyring-Session-Token") != "" {
				t.Error("a cookie request was given a token")
			}
			if res.Cookie(sessionCookie(client)) == nil {
				t.Error("the answer set no session cookie")
			}
		})
	}
}

func TestBearerHeadersAreIgnoredWithTheFeatureOff(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	b := newBearer(t, client, "App")

	res := b.get("/user/sessions").AssertStatus(401)
	if b.token != "" {
		t.Error("a token was given with the feature off")
	}
	if res.Cookie(sessionCookie(client)) == nil {
		t.Error("the session cookie wasn't set")
	}
}

func TestBearerRequestIgnoresTheSessionCookieUnderAnotherSpellingOrTwice(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "admin@example.test")
	name := sessionCookie(client)
	res := signIn(browser(client, "Browser"), "taylor@example.test", password)
	res.AssertOK()
	set := res.Cookie(name)
	if set == nil {
		t.Fatal("the sign in set no session cookie")
	}
	value := cookie.Encrypt(encrypterOf(t, client), name, set.Value)
	smuggled := strings.ReplaceAll(name, "_", "%5F") + "=" + value + "; " + name + "=" + value + "; " + name + "=" + value

	// The header signs a cookie request in, so it's one that would.
	browser(client, "Browser").WithHeader("Cookie", smuggled).GetJSON("/user/sessions").AssertOK()

	guest := &bearerClient{t: t, client: browser(client, "App").WithHeader("Cookie", smuggled)}
	guest.get("/user/sessions").AssertStatus(401)
	if guest.token == "" || keyring.BearerSessionIDForTest(encrypterOf(t, client), guest.token) == set.Value {
		t.Error("the bearer request was given the cookie's session")
	}

	// With a token for another session, the token's session it is: any
	// other would have been given a token of its own.
	admin := newBearer(t, client, "App")
	admin.signIn("admin@example.test", false).AssertOK()
	res = admin.sending().WithHeader("Cookie", smuggled).GetJSON("/user/sessions")
	res.AssertOK()
	if issued := res.Header.Get("Keyring-Session-Token"); issued != "" {
		t.Error("the bearer request left the token's session")
	}
}

func TestBearerTokenWhoseSessionIsGoneFromTheStoreIsGivenANewOne(t *testing.T) {
	parallel(t)

	client := newApp(t, bearing())
	b := newBearer(t, client, "App")
	// A token of the app's for a session the store doesn't have, as one
	// that expired or was flushed.
	id := session.NewID()
	b.token = mustIssue(t, encrypterOf(t, client), id)

	res := b.get("/login").AssertOK()

	// Laravel for Go starts a new session under a new ID, so the client is
	// given its token.
	issued := res.Header.Get("Keyring-Session-Token")
	if issued == "" {
		t.Fatal("the client was given no token for its new session")
	}
	if got := keyring.BearerSessionIDForTest(encrypterOf(t, client), issued); got == "" || got == id {
		t.Errorf("the new token names %q, want a new session's ID", got)
	}
	assertNoSessionCookies(t, client, res)
}
