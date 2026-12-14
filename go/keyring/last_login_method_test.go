package keyring_test

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/middleware"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// The last login method: the cookie a completed sign in sets, what's asked
// of the application first, and the login page's lastLoginMethod prop, as
// the PHP package's LastLoginMethodTest. The contract suite covers the
// HTTP side once more; this covers what it can't reach, such as the
// application's callback and its own code.

// lastMethod is Keyring with the feature on, changed as the test needs.
func lastMethod(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Features.LastLoginMethod = true
	}}, configure...)...)
}

// lastMethodApp is the tests' application, with the cookie left out of
// EncryptCookies as the docs have an application do, and routes of its own
// that read the method, forget it, and sign in having proved nothing.
func lastMethodApp(t testing.TB, k *keyring.Keyring[user], with ...laraveltest.Option) *laraveltest.Client {
	t.Helper()

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}

	with = append([]laraveltest.Option{
		laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}),
		laraveltest.RefreshDatabase,
	}, with...)

	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{k},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
			{Name: "0001_01_01_000003_create_password_reset_tokens_table", Run: createPasswordResetTokensTable},
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Replace(middleware.EncryptCookies{Except: k.UnencryptedCookies()})
		},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/last-method", func(r *web.Request) *web.Response {
				method := k.LastLoginMethod(r)
				if method == "" {
					return web.JSON(map[string]any{"method": nil})
				}

				return web.JSON(map[string]any{"method": method})
			})
			route.Delete("/last-method", func(r *web.Request) *web.Response {
				if err := k.ForgetLastLoginMethod(r); err != nil {
					return web.Fail(err)
				}

				return web.NoContent()
			})
			route.Post("/signed-in", func(r *web.Request) *web.Response {
				found, err := db.Table("users").Where("email", "=", "taylor@example.test").First[user](r)
				if err != nil {
					return web.Fail(err)
				}
				if _, err := k.SignInAs(r, &found, nil, false); err != nil {
					return web.Fail(err)
				}

				return web.NoContent()
			})
		}},
	}, with...)
}

// setCookie is the cookie the response set as the browser gets it: its
// value exactly as it was sent, not decrypted.
func setCookie(res *webtest.Response, name string) *http.Cookie {
	var found *http.Cookie
	for _, header := range res.Header.Values("Set-Cookie") {
		if set, err := http.ParseSetCookie(header); err == nil && set.Name == name {
			found = set
		}
	}

	return found
}

// methodIn is the cookie's value as the page's scripts decode it, or "" when
// the response didn't set it.
func methodIn(t testing.TB, res *webtest.Response, name string) string {
	t.Helper()

	set := setCookie(res, name)
	if set == nil {
		return ""
	}
	value, err := url.PathUnescape(set.Value)
	if err != nil {
		t.Fatal(err)
	}

	return value
}

// loginProps are the login page's props for a browser holding these
// cookies, as its scripts left them, and no others.
func loginProps(t testing.TB, client *laraveltest.Client, cookies map[string]string) map[string]any {
	t.Helper()

	b := browser(client, "Browser 1")
	for name, value := range cookies {
		b = b.WithCookie(name, value)
	}

	return b.GetJSON("/login").AssertOK().JSON[map[string]any]()["props"].(map[string]any)
}

const taylorEmail = "taylor@example.test"

func TestAPasswordSignInIsRememberedInACookieThePageCanRead(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, password).AssertOK()

	set := setCookie(res, "last_login_method")
	if set == nil || set.Value != "password" {
		t.Fatalf("the cookie is %+v, want password, unencrypted", set)
	}
	if set.HttpOnly || set.SameSite != http.SameSiteLaxMode || set.MaxAge != int(30*24*time.Hour/time.Second) {
		t.Errorf("the cookie is %+v, want readable by scripts, SameSite=Lax, for 30 days", set)
	}
}

func TestHTTPOnlyKeepsTheLastLoginMethodFromScripts(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(func(cfg *keyring.Config) { cfg.LastLoginMethod.HTTPOnly = true }))
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, password).AssertOK()

	if set := setCookie(res, "last_login_method"); set == nil || !set.HttpOnly {
		t.Errorf("the cookie is %+v, want HttpOnly", set)
	}
}

func TestTheLastLoginMethodIsKeptForCookieLifetime(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(func(cfg *keyring.Config) { cfg.LastLoginMethod.CookieLifetime = 7 * 24 * time.Hour }))
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, password).AssertOK()

	if set := setCookie(res, "last_login_method"); set == nil || set.MaxAge != int(7*24*time.Hour/time.Second) {
		t.Errorf("the cookie is %+v, want 7 days", set)
	}
}

// overHTTPS serves the application from an HTTPS APP_URL.
var overHTTPS = laraveltest.Env(map[string]string{"APP_URL": "https://app.example.com"})

func TestOverHTTPSTheLastLoginMethodIsNamedWithTheHostPrefix(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(), overHTTPS)
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, password).AssertOK()

	if set := setCookie(res, "__Host-last_login_method"); set == nil || set.Value != "password" || !set.Secure {
		t.Errorf("the cookie is %+v, want __Host-last_login_method, Secure", set)
	}
	if setCookie(res, "last_login_method") != nil {
		t.Error("the unprefixed cookie was set")
	}
}

func TestACookieTheAppNamedItselfIsLeftUnencryptedToo(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(func(cfg *keyring.Config) { cfg.LastLoginMethod.Cookie = "signed_in_with" }))
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, password).AssertOK()

	if got := methodIn(t, res, "signed_in_with"); got != "password" {
		t.Errorf("the cookie is %q", got)
	}
	if got := loginProps(t, client, map[string]string{"signed_in_with": "password"})["lastLoginMethod"]; got != "password" {
		t.Errorf("the prop is %v", got)
	}
}

func TestAPasskeySignInIsRememberedByItsFactorKey(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	id := createUser(t, client, taylorEmail)
	key := newPasskey(t)
	key.add(t, client, id, nil)
	b := browser(client, "Browser 1")

	res := signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	if got := methodIn(t, res, "last_login_method"); got != "passkey" {
		t.Errorf("the cookie is %q", got)
	}
}

func TestASingleSignOnIsRememberedByItsProvider(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(ssoOn))
	p := newIdP(t, client)
	linkedUser(t, client, p, taylorEmail, account{subject: "sub-1"})
	b := browser(client, "Elsewhere")

	res := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertOK()

	if got := methodIn(t, res, "last_login_method"); got != "sso:idp" {
		t.Errorf("the cookie is %q", got)
	}
}

func TestASingleSignOnIsRememberedOnceTheSecondFactorIsProvedARequestLater(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(ssoOn))
	p := newIdP(t, client)
	id, _ := linkedUser(t, client, p, taylorEmail, account{subject: "sub-1"})
	addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Elsewhere")

	first := b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1"})).AssertAccepted()
	second := answer(b, "totp", code(client, 0)).AssertOK()

	if setCookie(first, "last_login_method") != nil {
		t.Error("the first step set the cookie")
	}
	if got := methodIn(t, second, "last_login_method"); got != "sso:idp" {
		t.Errorf("the cookie is %q", got)
	}
}

func TestTheFirstFactorIsRememberedOnceTheSecondIsProvedToo(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	userWithApp(t, client, taylorEmail)
	b := browser(client, "Browser 1")

	first := signIn(b, taylorEmail, password).AssertStatus(202)
	second := answer(b, "totp", code(client, 0)).AssertOK()

	if setCookie(first, "last_login_method") != nil {
		t.Error("the first step set the cookie")
	}
	if got := methodIn(t, second, "last_login_method"); got != "password" {
		t.Errorf("the cookie is %q", got)
	}
}

func TestNothingIsRememberedForAWrongPassword(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, "not the password").AssertUnprocessable()

	if setCookie(res, "last_login_method") != nil {
		t.Error("a wrong password set the cookie")
	}
}

func TestNothingIsRememberedForAStepUp(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	createUser(t, client, taylorEmail)
	b := browser(client, "Browser 1")
	signIn(b, taylorEmail, password).AssertOK()
	b.GetJSON("/confirm").AssertOK()

	res := b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()

	if setCookie(res, "last_login_method") != nil {
		t.Error("a step-up set the cookie")
	}
}

func TestNothingIsRememberedForLinkingAnAccountAtAProvider(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(ssoOn))
	p := newIdP(t, client)
	createUser(t, client, taylorEmail)
	b := browser(client, "Browser 1")
	signIn(b, taylorEmail, password).AssertOK()

	res := linkSSO(t, p, b, account{subject: "sub-1"}).AssertOK().AssertJSONPath("status", "authenticator-added")

	if setCookie(res, "last_login_method") != nil {
		t.Error("linking set the cookie")
	}
}

func TestNothingIsRememberedForImpersonatingSomeone(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(func(cfg *keyring.Config) {
		cfg.Features.Impersonation = true
	}).AllowImpersonationWhen(func(_ context.Context, impersonator, _ *user) bool {
		return impersonator.Email == "admin@example.test"
	}))
	userWithApp(t, client, "admin@example.test")
	id := createUser(t, client, taylorEmail)
	b := browser(client, "Admin's browser")
	signIn(b, "admin@example.test", password).AssertStatus(202)
	answer(b, "totp", code(client, 0)).AssertOK()

	res := b.PostJSON("/impersonate/"+itoa(id), map[string]any{}).AssertOK().AssertJSONPath("status", "impersonation-started")

	if setCookie(res, "last_login_method") != nil {
		t.Error("impersonating set the cookie")
	}
}

func TestNothingIsRememberedWhenRememberMeSignsSomeoneBackIn(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	createUser(t, client, taylorEmail)
	b := browser(client, "Browser 1")

	back := lostSession(t, client, heldAfter(rememberMe(t, b)), "Browser 1")
	res := back.GetJSON("/user/sessions").AssertOK()

	if setCookie(res, "last_login_method") != nil {
		t.Error("remember me set the cookie")
	}
}

func TestThePasswordANewUserChoseIsRememberedWhenRegistrationSignsThemIn(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, registering(registrar{}, revealing, func(cfg *keyring.Config) {
		cfg.Features.LastLoginMethod = true
	}))

	res := browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK().
		AssertJSONPath("status", "authenticated")

	if got := methodIn(t, res, "last_login_method"); got != "password" {
		t.Errorf("the cookie is %q", got)
	}
}

func TestASignInStillCompletesWhenTheCookieCantBeSetAndSaysWhy(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(func(cfg *keyring.Config) { cfg.LastLoginMethod.Cookie = "signed in with" }))
	createUser(t, client, taylorEmail)
	b := browser(client, "Browser 1")

	res := signIn(b, taylorEmail, password).AssertOK()

	if !signedIn(t, b) {
		t.Error("the sign in didn't complete")
	}
	if len(res.Reported) != 1 || !strings.Contains(res.Reported[0].Error(), "LastLoginMethod.Cookie") {
		t.Errorf("reported %v", res.Reported)
	}
}

func TestNothingIsRememberedForASignInThatProvedNothing(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	createUser(t, client, taylorEmail)

	res := browser(client, "Browser 1").PostJSON("/signed-in", map[string]any{})

	if res.Status != 204 && res.Status != 422 {
		t.Fatalf("the sign in answered %d: %s", res.Status, res.Body)
	}
	if setCookie(res, "last_login_method") != nil || len(res.Reported) != 0 {
		t.Errorf("the cookie is %+v, reported %v", setCookie(res, "last_login_method"), res.Reported)
	}
}

func TestNothingIsRememberedWithTheFeatureOff(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, quick())
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, password).AssertOK()

	if setCookie(res, "last_login_method") != nil {
		t.Error("the cookie was set with the feature off")
	}
}

func TestTheAppIsAskedWithTheRequestTheUserAndTheMethod(t *testing.T) {
	parallel(t)

	var asked []string
	client := lastMethodApp(t, lastMethod().RememberLastLoginMethodWhen(func(r *web.Request, u *user, method string) bool {
		asked = append(asked, r.URL.Path, u.Email, method)

		return true
	}))
	createUser(t, client, taylorEmail)

	res := signIn(browser(client, "Browser 1"), taylorEmail, password).AssertOK()

	if strings.Join(asked, " ") != "/login taylor@example.test password" {
		t.Errorf("asked %v", asked)
	}
	if got := methodIn(t, res, "last_login_method"); got != "password" {
		t.Errorf("the cookie is %q", got)
	}
}

func TestNothingIsSetWhenTheAppSaysNoAndTheBrowsersCookieIsTakenBack(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod().RememberLastLoginMethodWhen(func(*web.Request, *user, string) bool { return false }))
	createUser(t, client, taylorEmail)
	b := browser(client, "Browser 1").WithCookie("last_login_method", "passkey")

	res := signIn(b, taylorEmail, password).AssertOK()

	if set := setCookie(res, "last_login_method"); set == nil || set.Value != "" || set.MaxAge >= 0 {
		t.Errorf("the cookie is %+v, want it taken back", set)
	}
}

func TestACallbackThatPanicsCountsAsANoIsReportedAndStillSignsIn(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod().RememberLastLoginMethodWhen(func(*web.Request, *user, string) bool { panic("no consent store") }))
	createUser(t, client, taylorEmail)
	b := browser(client, "Browser 1")

	res := signIn(b, taylorEmail, password).AssertOK()

	if setCookie(res, "last_login_method") != nil {
		t.Error("the cookie was set")
	}
	if !signedIn(t, b) {
		t.Error("the sign in didn't complete")
	}
	if len(res.Reported) != 1 || !strings.Contains(res.Reported[0].Error(), "no consent store") {
		t.Errorf("reported %v", res.Reported)
	}
}

func TestTheLoginPageGetsTheMethodTheBrowserLastUsed(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())

	if got := loginProps(t, client, map[string]string{"last_login_method": "passkey"})["lastLoginMethod"]; got != "passkey" {
		t.Errorf("the prop is %v", got)
	}
}

func TestOverHTTPSOnlyThePrefixedCookieIsRead(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(), overHTTPS)

	if got := loginProps(t, client, map[string]string{"last_login_method": "passkey"})["lastLoginMethod"]; got != nil {
		t.Errorf("the unprefixed cookie gave %v", got)
	}
	if got := loginProps(t, client, map[string]string{"__Host-last_login_method": "passkey"})["lastLoginMethod"]; got != "passkey" {
		t.Errorf("the prefixed cookie gave %v", got)
	}
}

func TestTheLoginPageGetsNullWhenTheBrowserHasNone(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())

	props := loginProps(t, client, nil)

	if got, ok := props["lastLoginMethod"]; !ok || got != nil {
		t.Errorf("the prop is %v, there %v", got, ok)
	}
}

func TestTheLoginPageGetsNullForAMethodItDoesntOffer(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())

	for _, value := range []string{"nope", "totp", "sso:gone", "sso:", "sso", "<script>alert(1)</script>"} {
		if got := loginProps(t, client, map[string]string{"last_login_method": value})["lastLoginMethod"]; got != nil {
			t.Errorf("%q gave %v", value, got)
		}
	}
}

func TestTheLoginPageGetsNullForAProviderItLeavesOffBecauseItCantBeBuilt(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(ssoOn, func(cfg *keyring.Config) {
		cfg.SSO.Providers = append(cfg.SSO.Providers, keyring.OIDCProvider("broken", "http://idp.example.test", "client", ""))
	}))

	props := loginProps(t, client, map[string]string{"last_login_method": "sso:broken"})

	if providers := props["providers"].([]any); len(providers) != 1 || providers[0].(map[string]any)["name"] != "idp" {
		t.Errorf("the providers are %v", providers)
	}
	if props["lastLoginMethod"] != nil {
		t.Errorf("the prop is %v", props["lastLoginMethod"])
	}
}

func TestTheLoginPageGetsAProviderThatIsStillConfigured(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(ssoOn))

	if got := loginProps(t, client, map[string]string{"last_login_method": "sso:idp"})["lastLoginMethod"]; got != "sso:idp" {
		t.Errorf("the prop is %v", got)
	}
}

func TestThePropIsLeftOutWithTheFeatureOff(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, quick())

	if props := loginProps(t, client, map[string]string{"last_login_method": "passkey"}); props["lastLoginMethod"] != nil || len(props) != 6 {
		t.Errorf("the props are %v", props)
	}
	if _, ok := loginProps(t, client, nil)["lastLoginMethod"]; ok {
		t.Error("the prop is there with the feature off")
	}
}

func TestTheAppsOwnCodeReadsNothingWithTheFeatureOff(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, quick())

	browser(client, "Browser 1").WithCookie("last_login_method", "password").GetJSON("/last-method").
		AssertOK().AssertExactJSON(map[string]any{"method": nil})
}

func TestTheAppsOwnCodeReadsAndForgetsIt(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	b := browser(client, "Browser 1").WithCookie("last_login_method", "password")

	b.GetJSON("/last-method").AssertOK().AssertExactJSON(map[string]any{"method": "password"})
	res := b.Delete("/last-method").AssertNoContent()

	if set := setCookie(res, "last_login_method"); set == nil || set.MaxAge >= 0 {
		t.Errorf("the cookie is %+v, want it taken back", set)
	}
}

func TestUnencryptedCookiesNameTheCookieOnlyWithTheFeatureOn(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		k    *keyring.Keyring[user]
		want string
	}{
		{quick(), ""},
		{lastMethod(), "last_login_method __Host-last_login_method __Secure-last_login_method"},
		{lastMethod(func(cfg *keyring.Config) { cfg.LastLoginMethod.Cookie = "signed_in_with" }), "signed_in_with"},
	} {
		lastMethodApp(t, c.k)

		if got := strings.Join(c.k.UnencryptedCookies(), " "); got != c.want {
			t.Errorf("UnencryptedCookies() is %q, want %q", got, c.want)
		}
	}
}

func TestAnEmailSignInIsRememberedAsEmailCode(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod(func(cfg *keyring.Config) { cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn() }))
	fake := mailtest.New(client)
	createUser(t, client, taylorEmail)
	b := browser(client, "Browser 1")
	askForCode(b, taylorEmail).AssertOK()

	res := typeCode(b, latestCode(t, fake, taylorEmail)).AssertOK()

	if got := methodIn(t, res, "last_login_method"); got != "email-code" {
		t.Fatalf("the cookie is %q, want email-code", got)
	}
	if got := loginProps(t, client, map[string]string{"last_login_method": "email-code"})["lastLoginMethod"]; got != "email-code" {
		t.Errorf("the prop is %v", got)
	}
}

func TestTheLoginPageGetsNullForThePasswordOrAnEmailedCodeWhileItDoesntSignIn(t *testing.T) {
	parallel(t)

	client := lastMethodApp(t, lastMethod())
	if got := loginProps(t, client, map[string]string{"last_login_method": "email-code"})["lastLoginMethod"]; got != nil {
		t.Errorf("email-code gave %v while emailed codes don't sign in", got)
	}

	client = lastMethodApp(t, lastMethod(func(cfg *keyring.Config) {
		cfg.Factors.Password = false
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
	}))
	if got := loginProps(t, client, map[string]string{"last_login_method": "password"})["lastLoginMethod"]; got != nil {
		t.Errorf("password gave %v without the password factor", got)
	}
}
