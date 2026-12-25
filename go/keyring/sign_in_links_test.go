package keyring_test

import (
	"context"
	"encoding/json"
	"html"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Sign-in links (EmailCodes.Link): a button in the sign-in email that does
// what typing the code does, in the browser that started the sign in, and
// nowhere else, as the PHP package's EmailCode::withLink().

// linking is an application with emailed codes that send links, the
// account's own limit raised so the tests can answer as often as they
// need, and taylor@example.test with an emailed code, signed in with the
// password in a browser that was then sent a code. It returns the browser.
func linking(t testing.TB, options []laraveltest.Option, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *mailtest.Fake, *laraveltest.Client) {
	t.Helper()

	client, fake := codingWith(t, options, &texts{}, nil, append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep().WithLink()
		cfg.Limits.PerAccount = 100
	}}, configure...)...)
	client.FreezeSecond() // the props' expiresAt is to the second
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)

	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()

	return client, fake, b
}

// sentLink is the link in the latest email, as the path and query a
// browser opens, and the code beside it.
func sentLink(t testing.TB, fake *mailtest.Fake) (string, string) {
	t.Helper()

	codes := codesTo(fake, "taylor@example.test")
	if len(codes) == 0 {
		t.Fatal("no code was emailed")
	}
	latest := codes[len(codes)-1]
	if latest.URL == "" {
		t.Fatal("the email has no link")
	}
	parsed, err := url.Parse(latest.URL)
	if err != nil {
		t.Fatal(err)
	}

	return parsed.RequestURI(), latest.Code
}

// pressed posts the code as the page's button does.
func pressed(b *laraveltest.Client, code string) *webtest.Response {
	return b.PostJSON("/login/challenge/email-code/link", map[string]any{"code": code})
}

// ended is the page for a link that can't sign in.
var ended = map[string]any{"page": "sign-in-link", "props": map[string]any{"code": nil, "sameBrowser": false, "url": nil, "expiresAt": nil}}

// elsewhereProps is the page for a link that works, opened in a browser
// that doesn't hold its sign in.
func elsewhereProps(client *laraveltest.Client, expires time.Duration) map[string]any {
	return map[string]any{"page": "sign-in-link", "props": map[string]any{
		"code": nil, "sameBrowser": false, "url": nil, "expiresAt": client.Now().Add(expires).UTC().Format("2006-01-02T15:04:05-07:00"),
	}}
}

func TestNoSignInLinkIsSentAndItsRoutesAreMissingUnlessEmailedCodesSendOne(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()

	if sent := codesTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].URL != "" {
		t.Fatalf("%d codes were sent, the first with a link: %v", len(sent), len(sent) == 1 && sent[0].URL != "")
	}
	b.GetJSON("/login/challenge/email-code/link?token=anything").AssertNotFound()
	pressed(b, latestCode(t, fake, "taylor@example.test")).AssertNotFound()
	if signedIn(t, b) {
		t.Fatal("the button signed the browser in")
	}
}

// Mail apps that offer to copy or fill in a code guess where it is: one
// run of digits beside the word "code", and a plain-text part that says
// the same. The subject leaves it out, as mail logs keep subjects.
func TestTheCodeIsWhereMailAppsLookForOneAndNotInTheSubject(t *testing.T) {
	parallel(t)

	for _, link := range []string{"", "https://example.com/login/challenge/email-code/link?token=a%2Bb"} {
		built := keyring.VerificationCode{Code: "04829137", Minutes: 10, URL: link}.Build(t.Context())
		if built.Subject != "Your verification code" ||
			!strings.HasPrefix(built.Text, "Your verification code is 04829137\n\nIt expires in 10 minutes.\n\n") ||
			!strings.HasPrefix(built.HTML, "<p>Your verification code is 04829137</p>\n<p>It expires in 10 minutes.</p>\n") ||
			strings.Contains(built.HTML, "<img") || strings.Contains(built.Text, "0482 9137") {
			t.Fatalf("%+v", built)
		}
		if strings.Contains(built.Text, "Sign in") != (link != "") {
			t.Fatalf("%q", built.Text)
		}
	}
}

func TestASignInLinkComesInTheSameEmailAsTheCodeAsAButtonBesideIt(t *testing.T) {
	parallel(t)

	client, fake, _ := linking(t, nil)
	codes := codesTo(fake, "taylor@example.test")
	if len(codes) != 1 {
		t.Fatalf("%d codes were emailed", len(codes))
	}
	link := codes[0].URL
	if !strings.HasPrefix(link, "http://localhost/login/challenge/email-code/link?token=") {
		t.Fatalf("the link is %s", link)
	}

	built := codes[0].Build(client.Context())
	if !strings.Contains(built.Text, "Your verification code is "+codes[0].Code) || !strings.Contains(built.Text, "Sign in: "+link) ||
		!strings.Contains(built.Text, "only works in the browser where you started signing in. Anywhere else, type the code in that browser instead.") {
		t.Fatalf("%s", built.Text)
	}
	if !strings.Contains(built.HTML, `<a href="`+html.EscapeString(link)+`">Sign in</a>`) {
		t.Fatalf("%s", built.HTML)
	}
	if printed := codes[0].String(); strings.Contains(printed, codes[0].Code) || strings.Contains(printed, "token") {
		t.Fatalf("%s", printed)
	}
}

// The token is the PHP package's: the JSON EmailCode::linkFor() seals,
// encrypted as Crypt::encryptString() does, so a link either sends opens
// in the other.
func TestASignInLinksTokenIsSealedAsThePHPPackageSealsIt(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	link, code := sentLink(t, fake)
	parsed, _ := url.Parse(link)

	plain, err := crypt.DecryptString(client.Context(), parsed.Query().Get("token"))
	if err != nil {
		t.Fatal(err)
	}
	attempt := b.GetJSON("/attempt-id").AssertOK().Body
	expires := client.Now().Add(10 * time.Minute).Unix()
	if want := `["keyring-sign-in-link","` + attempt + `","` + code + `",` + jsonNumber(expires) + `]`; plain != want {
		t.Fatalf("the token holds %s, not %s", plain, want)
	}

	// One sealed by hand, as the PHP package would, opens here.
	sealed, err := crypt.EncryptString(client.Context(), `["keyring-sign-in-link","`+attempt+`","`+code+`",`+jsonNumber(expires)+`]`)
	if err != nil {
		t.Fatal(err)
	}
	b.GetJSON("/login/challenge/email-code/link?token="+url.QueryEscape(sealed)).AssertOK().
		AssertJSONPath("props.sameBrowser", true).AssertJSONPath("props.code", code)
}

func jsonNumber(n int64) string {
	encoded, _ := json.Marshal(n)

	return string(encoded)
}

func TestOpeningASignInLinkAsAMailScannerDoesChangesNothing(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	link, code := sentLink(t, fake)

	for range 3 {
		browser(client, "Scanner").GetJSON(link).AssertOK().AssertExactJSON(elsewhereProps(client, 10*time.Minute))
	}
	b.GetJSON(link).AssertOK().AssertJSONPath("props.sameBrowser", true)

	if signedIn(t, b) {
		t.Fatal("opening the link signed the browser in")
	}
	if count(loggedTypes(t, client), "signed_in") != 0 {
		t.Fatal("opening the link logged a sign in")
	}
	answer(b, "email-code", code).AssertOK().AssertJSONPath("status", "authenticated")
}

func TestASignInLinksButtonSignsInTheBrowserThatStarted(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	link, code := sentLink(t, fake)

	b.GetJSON(link).AssertOK().AssertExactJSON(map[string]any{"page": "sign-in-link", "props": map[string]any{
		"code": code, "sameBrowser": true, "url": "/login/challenge/email-code/link",
		"expiresAt": client.Now().Add(10 * time.Minute).UTC().Format("2006-01-02T15:04:05-07:00"),
	}})

	pressed(b, code).AssertOK().AssertJSONPath("status", "authenticated").AssertJSONPath("redirect", site("/dashboard"))
	if !signedIn(t, b) {
		t.Fatal("the button didn't sign the browser in")
	}
	signedInAs := loggedOf(t, client, "signed_in")
	if len(signedInAs) != 1 || metaOf(signedInAs[0]) != `{"factors":["password","email-code"]}` {
		t.Fatalf("%+v", signedInAs)
	}
}

// Scanners keep the pages they open, and some publish them, so the page
// anywhere else asks for the code from the email rather than showing it.
func TestASignInLinkNeitherShowsTheCodeNorSignsInAnotherBrowser(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	link, code := sentLink(t, fake)
	other := browser(client, "Browser 2")

	other.GetJSON(link).AssertOK().AssertExactJSON(elsewhereProps(client, 10*time.Minute))
	pressed(other, code).AssertUnprocessable().AssertJSONPath("page", "login").
		AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
	if signedIn(t, other) {
		t.Fatal("the other browser was signed in")
	}

	answer(b, "email-code", code).AssertOK()
}

func TestASignInLinkNeitherShowsTheCodeNorSignsInABrowserSignedInAlready(t *testing.T) {
	parallel(t)

	client, fake, _ := linking(t, nil)
	link, _ := sentLink(t, fake)

	// Such as a phone.
	phone := browser(client, "Phone")
	phone.PostJSON("/sign-in-with-password", map[string]any{}).AssertNoContent()
	phone.GetJSON(link).AssertOK().AssertExactJSON(elsewhereProps(client, 10*time.Minute))
}

func TestASignInLinkWontFinishASignInAnotherBrowserHasUnderWay(t *testing.T) {
	parallel(t)

	client, fake, _ := linking(t, nil)
	link, code := sentLink(t, fake)

	// Someone else with the password, waiting for the owner to press it.
	other := browser(client, "Browser 2")
	passwordStep(t, other, "taylor@example.test")
	other.GetJSON(link).AssertOK().AssertExactJSON(ended)
	pressed(other, code).AssertUnprocessable().AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	if signedIn(t, other) {
		t.Fatal("the link finished another browser's sign in")
	}
}

// Its code only finishes the attempt it was sent for, so asking for it to
// be typed into the new one would only use up a guess.
func TestASignInLinkHasEndedForABrowserThatStartedSigningInAgain(t *testing.T) {
	parallel(t)

	_, fake, b := linking(t, nil)
	link, _ := sentLink(t, fake)

	passwordStep(t, b, "taylor@example.test")
	b.GetJSON(link).AssertOK().AssertExactJSON(ended)
}

func TestASignInLinkWorksOnce(t *testing.T) {
	parallel(t)

	_, fake, b := linking(t, nil)
	link, code := sentLink(t, fake)

	pressed(b, code).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	b.GetJSON(link).AssertOK().AssertExactJSON(ended)
	pressed(b, code).AssertUnprocessable()
}

func TestASignInLinkStopsWorkingOnceTheCodeIsTyped(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	link, code := sentLink(t, fake)

	answer(b, "email-code", code).AssertOK()
	browser(client, "Browser 2").GetJSON(link).AssertOK().AssertExactJSON(ended)
}

func TestASignInLinkUsesTheCodeUpSoItCantBeTypedAfterwards(t *testing.T) {
	parallel(t)

	// On the cookie driver, a copy of the session is a copy of what it
	// held: the sign in as it was before the button was pressed.
	client, fake, b := linking(t, []laraveltest.Option{laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"})})
	_, code := sentLink(t, fake)
	unspent := copyOf(t, client, b.GetJSON("/login/challenge").Cookie(sessionCookie(client)), "Browser 1")

	pressed(b, code).AssertOK()

	answer(unspent, "email-code", code).AssertUnprocessable().AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	if signedIn(t, unspent) {
		t.Fatal("the code was typed after the link used it")
	}
}

func TestASignInLinkEndsWithItsCode(t *testing.T) {
	parallel(t)

	for _, end := range []string{"expired", "replaced", "out of guesses"} {
		t.Run(end, func(t *testing.T) {
			client, fake, b := linking(t, nil)
			link, code := sentLink(t, fake)

			switch end {
			case "expired":
				client.Travel(11 * time.Minute)
			case "replaced":
				b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
			case "out of guesses":
				for range 5 {
					answer(b, "email-code", wrongCode(code))
				}
			}

			b.GetJSON(link).AssertOK().AssertExactJSON(ended)
			if res := pressed(b, code); res.Status != 422 {
				t.Fatalf("the button answered %d", res.Status)
			}
			if signedIn(t, b) {
				t.Fatal("a link that had ended signed the browser in")
			}
		})
	}
}

func TestASignInLinkEndsWithTheSignInThoughItsCodeHasTimeLeft(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	client.Travel(5 * time.Minute)
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	link, _ := sentLink(t, fake)

	b.GetJSON(link).AssertJSONPath("props.expiresAt", client.Now().Add(5*time.Minute).UTC().Format("2006-01-02T15:04:05-07:00"))

	client.Travel(5*time.Minute + time.Second)
	b.GetJSON(link).AssertOK().AssertExactJSON(ended)
}

func TestAWrongCodeSentWithTheButtonCountsAgainstTheSameGuesses(t *testing.T) {
	parallel(t)

	_, fake, b := linking(t, nil)
	_, code := sentLink(t, fake)

	for range 4 {
		answer(b, "email-code", wrongCode(code)).AssertUnprocessable()
	}

	pressed(b, wrongCode(code)).AssertUnprocessable().AssertJSONPath("errors.code.0", "Too many wrong codes. Please start again.")
	pressed(b, code).AssertUnprocessable().AssertJSONPath("errors.code.0", "Too many wrong codes. Please start again.")
	if signedIn(t, b) {
		t.Fatal("the button signed in after the guesses ran out")
	}
}

func TestASignInLinksButtonIsHeldToTheAccountsRateLimits(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil, func(cfg *keyring.Config) { cfg.Limits.PerAccount = 2 })
	_, code := sentLink(t, fake)

	for range 2 {
		answer(b, "email-code", wrongCode(code)).AssertUnprocessable()
	}
	limited := pressed(b, code).AssertStatus(429)
	if message, _ := limited.JSON[map[string]any]()["errors"].(map[string]any)["code"].([]any)[0].(string); !strings.HasPrefix(message, "Too many login attempts.") {
		t.Fatalf("%v", limited.JSON[map[string]any]())
	}
	if signedIn(t, b) {
		t.Fatal("the button got past the limit")
	}

	client.Travel(61 * time.Second)
	pressed(b, code).AssertOK().AssertJSONPath("status", "authenticated")
}

func TestASignInLinksPageOpensSixtyTimesAMinuteFromOneAddress(t *testing.T) {
	parallel(t)

	_, fake, b := linking(t, nil)
	link, _ := sentLink(t, fake)

	for range 60 {
		b.GetJSON(link).AssertOK()
	}
	b.GetJSON(link).AssertStatus(429)
}

func TestASignInLinksButtonAnswersAFrontendAsTheChallengeDoes(t *testing.T) {
	parallel(t)

	_, fake, b := linking(t, nil)
	_, code := sentLink(t, fake)

	pressed(b, wrongCode(code)).AssertUnprocessable().AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	pressed(b, code).AssertOK().AssertJSONPath("status", "authenticated").AssertJSONPath("redirect", site("/dashboard"))
}

func TestASignInLinkKeyringDidntMakeIsLoggedAndShowsNoCode(t *testing.T) {
	parallel(t)

	for name, token := range map[string]func(ctx context.Context) string{
		"garbled": func(context.Context) string { return "not-a-link" },
		"something else Keyring encrypted": func(ctx context.Context) string {
			sealed, _ := crypt.EncryptString(ctx, `["attempt","code"]`)
			return sealed
		},
		"a link missing its parts": func(ctx context.Context) string {
			sealed, _ := crypt.EncryptString(ctx, `["keyring-sign-in-link","attempt"]`)
			return sealed
		},
		"a link whose expiry isn't an integer": func(ctx context.Context) string {
			sealed, _ := crypt.EncryptString(ctx, `["keyring-sign-in-link","attempt","12345678",1.5]`)
			return sealed
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, _, b := linking(t, nil)

			b.GetJSON("/login/challenge/email-code/link?token=" + url.QueryEscape(token(client.Context()))).AssertOK().AssertExactJSON(ended)

			refused := loggedOf(t, client, "link_refused")
			if len(refused) != 1 || metaOf(refused[0]) != `{"link":"sign_in_link","reason":"token"}` || refused[0].AuthenticatableID != nil {
				t.Fatalf("%+v", refused)
			}
		})
	}
}

// Mail scanners open links after they're used, so a link that has ended
// isn't a refusal.
func TestASignInLinkThatHasEndedIsntLogged(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	link, code := sentLink(t, fake)
	pressed(b, code).AssertOK()

	browser(client, "Scanner").GetJSON(link).AssertOK().AssertExactJSON(ended)
	if refused := loggedOf(t, client, "link_refused"); len(refused) != 0 {
		t.Fatalf("%+v", refused)
	}
}

// ownCode is an application's own code email, which takes no link.
type ownCode struct{ code string }

func (c ownCode) Build(context.Context) mail.Message {
	return mail.Message{Subject: "Sign in", Text: "Your code: " + c.code}
}

func TestAnApplicationsOwnCodeEmailThatTakesNoLinkIsStillSent(t *testing.T) {
	var mu sync.Mutex
	var given []keyring.VerificationCode
	_, fake, b := linking(t, nil, func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes.Mail = func(_ context.Context, code keyring.VerificationCode) mail.Mailable {
			mu.Lock()
			defer mu.Unlock()
			given = append(given, code)

			return ownCode{code: code.Code}
		}
	})

	sent := fake.Sent[ownCode]()
	if len(sent) != 1 || len(given) != 1 || given[0].URL == "" {
		t.Fatalf("%d emails were sent and Mail was given %d codes, the first with a link: %v", len(sent), len(given), len(given) == 1 && given[0].URL != "")
	}
	answer(b, "email-code", sent[0].Mailable.code).AssertOK().AssertJSONPath("status", "authenticated")
}

// As a browser without JavaScript posts the button's form: a redirect.
func TestASignInLinksButtonPostedAsAFormRedirectsOrSendsBackWithTheError(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, []laraveltest.Option{withInertia})
	_, code := sentLink(t, fake)
	other := browser(client, "Browser 2")

	pageVisit(other).Post("/login/challenge/email-code/link", url.Values{"code": {code}}).AssertRedirect(site("/login"))
	inertiaVisit(other).Get("/login").AssertOK().AssertJSONPath("props.errors.email", "Your sign in timed out. Please start again.")
	if signedIn(t, other) {
		t.Fatal("the other browser was signed in")
	}

	pageVisit(b).Post("/login/challenge/email-code/link", url.Values{"code": {code}}).AssertRedirect(site("/dashboard"))
	if !signedIn(t, b) {
		t.Fatal("the button didn't sign the browser in")
	}
}

func TestASignInLinkStartsAtTheLinkRootNeverTheRequestsHost(t *testing.T) {
	parallel(t)

	client, fake, _ := linking(t, nil, func(cfg *keyring.Config) {
		cfg.LinkRoot = func(context.Context) string { return "https://app.example.test/" }
	})

	// A second sign in, asked with another Host.
	other := browser(client, "Browser 2").WithHeader("Host", "evil.example")
	passwordStep(t, other, "taylor@example.test")
	other.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()

	codes := codesTo(fake, "taylor@example.test")
	if len(codes) != 2 {
		t.Fatalf("%d codes were sent", len(codes))
	}
	for _, sent := range codes {
		if !strings.HasPrefix(sent.URL, "https://app.example.test/login/challenge/email-code/link?token=") || strings.Contains(sent.URL, "evil.example") {
			t.Fatalf("the link is %s", sent.URL)
		}
	}
}

func TestASignInLinkUnderAPrefixIsEmailedAndPostsWhereTheRoutesAre(t *testing.T) {
	parallel(t)

	client, fake := codingWith(t, nil, &texts{}, nil, func(cfg *keyring.Config) {
		cfg.Prefix = "/account"
		cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep().WithLink()
		cfg.Limits.PerAccount = 100
	})
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	b.PostJSON("/account/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertStatus(202)
	b.PostJSON("/account/login/challenge/email-code/send", map[string]any{}).AssertOK()

	link, code := sentLink(t, fake)
	if !strings.HasPrefix(link, "/account/login/challenge/email-code/link?token=") {
		t.Fatalf("the link is %s", link)
	}
	b.GetJSON(link).AssertOK().AssertJSONPath("props.sameBrowser", true).AssertJSONPath("props.code", code).
		AssertJSONPath("props.url", "/account/login/challenge/email-code/link")
	b.PostJSON("/account/login/challenge/email-code/link", map[string]any{"code": code}).AssertOK().AssertJSONPath("status", "authenticated")
}

// Register copies the settings, so flipping Link afterwards on the ones the
// application kept can't send links to routes that were never added.
func TestFlippingLinkAfterRegisterDoesNotSendLinksToMissingRoutes(t *testing.T) {
	parallel(t)

	settings := keyring.EmailCodesAsExtraStep()
	client, fake := codingWith(t, nil, &texts{}, nil, func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = settings
		cfg.Limits.PerAccount = 100
	})
	settings.Link = true

	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()

	if sent := codesTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].URL != "" {
		t.Fatalf("%d codes were sent, the first with a link: %v", len(sent), len(sent) == 1 && sent[0].URL != "")
	}
	b.GetJSON("/login/challenge/email-code/link?token=anything").AssertNotFound()
}

func TestASignInLinkIsSentWithTheHeadersOfAPageAnEmailedLinkOpens(t *testing.T) {
	parallel(t)

	_, fake, b := linking(t, []laraveltest.Option{withInertia})
	link, code := sentLink(t, fake)
	visit := inertiaVisit(b)

	visit.Get(link).AssertOK().AssertJSONPath("component", "auth/sign-in-link").
		AssertHeader("Referrer-Policy", "no-referrer").AssertHeader("X-Frame-Options", "DENY").
		AssertHeader("Cache-Control", "no-store, private")

	// An Inertia app keeps the page's policy, so it loads the next in full.
	visit.Post("/login/challenge/email-code/link", url.Values{"code": {code}}).
		AssertConflict().AssertHeader("X-Inertia-Location", site("/dashboard"))
}

func TestASignInLinkIsntSentForAStepUpOrToAddTheAddress(t *testing.T) {
	parallel(t)

	client, fake, b := linking(t, nil)
	_, code := sentLink(t, fake)
	answer(b, "email-code", code).AssertOK()

	client.Travel(16 * time.Minute)
	b.DeleteJSON("/user/sessions", map[string]any{}).AssertStatus(423)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202)
	b.PostJSON("/confirm/email-code/send", map[string]any{}).AssertOK()
	b.PostJSON("/confirm/email-code", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}).AssertOK()
	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()

	codes := codesTo(fake, "taylor@example.test")
	if len(codes) != 3 || codes[1].URL != "" || codes[2].URL != "" || !codes[2].Enrolling {
		t.Fatalf("%d codes were sent", len(codes))
	}
}

// textsFor is a code factor's sender that also sends a sign in's or
// step-up's code itself, as a PHP CodeFactor overriding deliverFor() does.
type textsFor struct {
	*texts
	mu       sync.Mutex
	attempts []keyring.CodeAttempt
	codes    []string
}

func (s *textsFor) DeliverFor(_ context.Context, attempt keyring.CodeAttempt, _ *user, _ keyring.CodeRecipient, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attempts = append(s.attempts, attempt)
	s.codes = append(s.codes, code)

	return nil
}

func TestACodeFactorsSenderCanSendASignInsOrStepUpsCodeWithItsAttempt(t *testing.T) {
	parallel(t)

	sender := &textsFor{texts: &texts{}}
	phone := "+44 1"
	client, _ := coding(t, sender.texts, func(f *keyring.CodeFactor[user]) { f.Sender = sender })
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")

	// An enrollment's code has no attempt, so it goes through Deliver.
	withPassword(t, client).PostJSON("/user/authenticators/text", map[string]any{"phone": "+44 2", "password": password}).AssertOK()
	if sent := sender.to("+44 2"); len(sent) != 1 || !sent[0].to.Enrolling {
		t.Fatalf("Deliver sent %d codes", len(sent))
	}

	addStep(t, client, id, "text", &phone, 30)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/text/send", map[string]any{}).AssertOK()
	attempt := b.GetJSON("/attempt-id").AssertOK().Body
	if len(sender.attempts) != 1 || sender.attempts[0].ID != attempt || sender.attempts[0].Purpose != "login" ||
		!sender.attempts[0].ExpiresAt.Equal(client.Now().Add(10*time.Minute)) {
		t.Fatalf("%+v", sender.attempts)
	}
	answer(b, "text", sender.codes[0]).AssertOK()

	client.Travel(16 * time.Minute)
	b.DeleteJSON("/user/sessions", map[string]any{}).AssertStatus(423)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202)
	b.PostJSON("/confirm/text/send", map[string]any{}).AssertOK()
	if len(sender.attempts) != 2 || sender.attempts[1].Purpose != "confirm" || sender.attempts[1].ID == attempt {
		t.Fatalf("%+v", sender.attempts)
	}
	b.PostJSON("/confirm/text", map[string]any{"code": sender.codes[1]}).AssertOK().AssertJSONPath("status", "authenticated")

	if sent := sender.to(phone); len(sent) != 0 {
		t.Fatalf("Deliver sent %d codes", len(sent))
	}
}
