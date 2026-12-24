package keyring_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Signing in with a code emailed to the address typed
// (EmailCodesAsSignIn): POST /login/email-code/send, then POST
// /login/email-code.

// signingInByEmail is Keyring with emailed codes that sign users in.
func signingInByEmail(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
	}}, configure...)...)
}

// emailSigningIn is an application whose emailed codes sign users in.
func emailSigningIn(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	return emailSigningInWith(t, signingInByEmail(configure...))
}

// emailSigningInWith is an application with k, and its mail.
func emailSigningInWith(t testing.TB, k *keyring.Keyring[user]) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	client := newApp(t, k)

	return client, mailtest.New(client)
}

// askForCode asks for a code for the address.
func askForCode(b *laraveltest.Client, email string) *webtest.Response {
	return b.PostJSON("/login/email-code/send", map[string]any{"email": email})
}

// typeCode types the code for the email sign in the browser asked for.
func typeCode(b *laraveltest.Client, code string) *webtest.Response {
	return b.PostJSON("/login/email-code", map[string]any{"code": code})
}

// createUserWithoutPassword adds a user with no password, their address
// verified unless unverified, and returns their ID.
func createUserWithoutPassword(t testing.TB, client *laraveltest.Client, email string, unverified bool) int64 {
	t.Helper()

	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	values := db.Values{"name": "Taylor", "email": email, "created_at": now, "updated_at": now}
	if !unverified {
		values["email_verified_at"] = now
	}
	id, err := db.Table("users").InsertGetID(client.Context(), values)
	if err != nil {
		t.Fatal(err)
	}

	return id
}

func TestACodeEmailedToTheAddressSignsIn(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	askForCode(b, " Taylor@Example.test ").AssertOK().AssertExactJSON(map[string]any{"status": "code-sent", "message": "We sent you a new code."})
	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertOK().AssertJSONPath("status", "authenticated")

	if !signedIn(t, b) {
		t.Fatal("the browser isn't signed in")
	}
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 1 {
		t.Fatalf("the session is %+v, want one at AAL1", rows)
	}
}

func TestAnAddressWithNoAccountGetsTheSameAnswerAndIsSentNothing(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	b := browser(client, "Browser 1")

	askForCode(b, "nobody@example.test").AssertOK().AssertExactJSON(map[string]any{"status": "code-sent", "message": "We sent you a new code."})

	if codes := codesTo(fake, "nobody@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent", len(codes))
	}
	b.GetJSON("/login").AssertJSONPath("props.emailSignIn.sent", true).AssertJSONPath("props.emailSignIn.length", float64(8))
}

func TestAWrongCodeIsRefusedAsACodeForAnAddressWithNoAccountIs(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")
	known := browser(client, "Browser 1")
	unknown := browser(client, "Browser 2")
	askForCode(known, "taylor@example.test").AssertOK()
	askForCode(unknown, "nobody@example.test").AssertOK()
	sent := latestCode(t, fake, "taylor@example.test")

	refused := map[string]any{
		"message": "These credentials do not match our records.",
		"errors":  map[string]any{"code": []any{"These credentials do not match our records."}},
		"reason":  "invalid_credentials",
	}
	typeCode(known, wrongCode(sent)).AssertUnprocessable().AssertExactJSON(refused)
	typeCode(unknown, sent).AssertUnprocessable().AssertExactJSON(refused)

	typeCode(known, sent).AssertOK()
}

func TestFiveWrongGuessesEndAnEmailSignInWithAnAccountOrWithout(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")

	for i, email := range []string{"taylor@example.test", "nobody@example.test"} {
		b := browser(client, "Browser "+email)
		askForCode(b, email).AssertOK()
		guess := "00000000"
		if i == 0 {
			guess = wrongCode(latestCode(t, fake, email))
		}
		for range 5 {
			typeCode(b, guess).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
		}

		typeCode(b, guess).AssertUnprocessable().AssertJSONPath("reason", "too_many_codes").AssertJSONPath("page", "login")
		typeCode(b, guess).AssertUnprocessable().AssertJSONPath("reason", "expired")
	}
}

func TestAskingAgainAfterTheLastWrongGuessStartsAnEmailSignInWhoseCodeWorks(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	askForCode(b, "taylor@example.test").AssertOK()
	guess := wrongCode(latestCode(t, fake, "taylor@example.test"))
	for range 5 {
		typeCode(b, guess).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
	}

	askForCode(b, "taylor@example.test").AssertOK()
	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 2 {
		t.Fatalf("%d codes were sent, want 2", len(codes))
	}
	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertOK().AssertJSONPath("status", "authenticated")
}

func TestAskingAgainAfterTheLastWrongGuessStartsOverForAnAddressWithNoAccount(t *testing.T) {
	parallel(t)

	client, _ := emailSigningIn(t)
	b := browser(client, "Browser 1")
	askForCode(b, "nobody@example.test").AssertOK()
	for range 5 {
		typeCode(b, "00000000").AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
	}

	askForCode(b, "nobody@example.test").AssertOK()
	typeCode(b, "00000000").AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
}

func TestWithoutAskingForACodeThereIsNothingToTypeItFor(t *testing.T) {
	parallel(t)

	client, _ := emailSigningIn(t)

	typeCode(browser(client, "Browser 1"), "12345678").AssertUnprocessable().
		AssertJSONPath("reason", "expired").
		AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
}

func TestAnAddressIsSentThreeCodesInTenMinutesWithAnAccountOrWithout(t *testing.T) {
	parallel(t)

	// Without the six presses a minute an IP address gets, which would
	// refuse the last of these first: one of its own checks it.
	client, fake := emailSigningIn(t, func(cfg *keyring.Config) { cfg.Limits.GuestForms = 0 })
	// The wait said is counted from now: a second ticking over would
	// shorten it.
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	for _, email := range []string{"taylor@example.test", "nobody@example.test"} {
		b := browser(client, "Browser "+email)
		for range 3 {
			askForCode(b, email).AssertOK()
		}
		askForCode(b, email).AssertStatus(429).AssertJSONPath("reason", "throttled").AssertJSONPath("errors.email.0", "Too many login attempts. Please try again in 600 seconds.")
	}

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 3 {
		t.Fatalf("%d codes were sent, want 3", len(codes))
	}
}

func TestSomeoneTheApplicationKeepsOutIsSentNothing(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, signingInByEmail().AllowSignInWhen(func(context.Context, *user) bool { return false }))
	createUser(t, client, "taylor@example.test")

	askForCode(browser(client, "Browser 1"), "taylor@example.test").AssertOK()

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent", len(codes))
	}
}

func TestAnEmailSignInVerifiesAnAccountWithoutAPassword(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
	createUserWithoutPassword(t, client, "ada@example.test", true)
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "ada@example.test")).AssertOK()

	if verifiedAt(t, client, "ada@example.test") == nil {
		t.Fatal("the address wasn't verified")
	}
}

func TestAnUnverifiedAccountWithAPasswordIsSentNoCode(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email_verified_at": nil}); err != nil {
		t.Fatal(err)
	}

	askForCode(browser(client, "Browser 1"), "taylor@example.test").AssertOK()

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent", len(codes))
	}
}

func TestThePolicyStillAsksForASecondFactorAfterAnEmailSignIn(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	id := createUserWithoutPassword(t, client, "taylor@example.test", false)
	addAppAgo(t, client, id, 30)
	b := browser(client, "Browser 1")

	askForCode(b, "taylor@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertStatus(202).AssertJSONPath("page", "challenge")
	b.GetJSON("/login/challenge").AssertJSONPath("props.factor", "totp")
	answer(b, "totp", code(client, 0)).AssertOK().AssertJSONPath("status", "authenticated")

	// The code is no factor: only the app counts.
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 1 {
		t.Fatalf("the session is %+v, want one at AAL1", rows)
	}
}

func TestAnUnverifiedAccountWithAPasswordIsSentNoCodeWithRegistrationOff(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t, func(cfg *keyring.Config) { cfg.Features.EmailVerification = true })
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email_verified_at": nil}); err != nil {
		t.Fatal(err)
	}

	askForCode(browser(client, "Browser 1"), "taylor@example.test").AssertOK()

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent", len(codes))
	}
}

func TestAnEmailSignInThatVerifiesTheAddressSignsOutWhoeverRegisteredIt(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, quick(hidingRegistration, revealing, signingInByEmailToo).CreateUsersWith(noPasswordRegistrar{}))
	registrant := browser(client, "Browser 1")
	registrant.PostJSON("/register", map[string]any{"name": "Ada", "email": "ada@example.test"}).AssertOK().AssertJSONPath("status", "authenticated")
	owner := browser(client, "Browser 2")

	askForCode(owner, "ada@example.test").AssertOK()
	typeCode(owner, latestCode(t, fake, "ada@example.test")).AssertOK()

	if !signedIn(t, owner) {
		t.Fatal("the owner isn't signed in")
	}
	ended := 0
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil && *row.EndReason == "revoked" {
			ended++
		}
	}
	if ended != 1 {
		t.Fatalf("%d sessions ended as revoked, want the registrant's", ended)
	}
}

func TestATypedCodeWithNoCodeOnRecordCountsAGuess(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t, func(cfg *keyring.Config) { cfg.Factors.EmailCodes.ExpireAfter = time.Minute })
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	askForCode(b, "taylor@example.test").AssertOK()
	sent := latestCode(t, fake, "taylor@example.test")
	client.Travel(2 * time.Minute)

	for range 5 {
		typeCode(b, sent).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
	}

	typeCode(b, sent).AssertUnprocessable().AssertJSONPath("reason", "too_many_codes")
}

// aliasedUsers find an account by its address with any +tag on it, as an
// application's own users might.
type aliasedUsers struct {
	auth.ModelUsers[user]
}

func (u aliasedUsers) FindForLogin(ctx context.Context, login string) (*user, error) {
	name, domain, _ := strings.Cut(login, "@")
	name, _, _ = strings.Cut(name, "+")

	return u.ModelUsers.FindForLogin(ctx, name+"@"+domain)
}

func TestAnAccountIsSentItsCodesAtMostHoweverItsAddressIsTyped(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, signingInByEmail(func(cfg *keyring.Config) { cfg.Limits.Codes = 2 }).FindUsersWith(aliasedUsers{}))
	createUser(t, client, "taylor@example.test")

	// Each address is asked once, under its own limit: the third, for the
	// same account, is answered the same and sent nothing.
	for _, typed := range []string{"taylor@example.test", "taylor+a@example.test", "taylor+b@example.test"} {
		askForCode(browser(client, "Browser 1"), typed).AssertOK()
	}

	if codes := codesTo(fake, "taylor@example.test"); len(codes) != 2 {
		t.Fatalf("%d codes were sent, want 2", len(codes))
	}
}

func TestStartingAnotherSignInForgetsTheEmailSignIn(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	askForCode(b, "taylor@example.test").AssertOK()

	signIn(b, "taylor@example.test", wrong).AssertUnprocessable()

	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertUnprocessable().AssertJSONPath("reason", "expired")
}

func TestTheSignInLinkSignsInAnEmailSignInFromTheBrowserThatAsked(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t, func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn().WithLink()
	})
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	askForCode(b, "taylor@example.test").AssertOK()
	link, sent := sentLink(t, fake)

	browser(client, "Browser 2").GetJSON(link).AssertOK().AssertJSONPath("props.sameBrowser", false).AssertJSONPath("props.code", nil)
	b.GetJSON(link).AssertOK().AssertJSONPath("props.sameBrowser", true).AssertJSONPath("props.code", sent)

	pressed(b, sent).AssertOK().AssertJSONPath("status", "authenticated")
}

func TestEveryUserHasAnEmailedCodeNobodyAddsOrRemoves(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) { cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn() })
	id := createUser(t, client, "taylor@example.test")
	// One added while emailed codes were a step counts for nothing.
	addStep(t, client, id, "email-code", nil, 30)
	b := withPassword(t, client)

	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertNotFound()

	methods, err := keyring.From[user](client.Context()).SignInMethods(client.Context(), loadUser(t, client, id))
	if err != nil {
		t.Fatal(err)
	}
	if len(methods.Authenticators) != 0 || len(methods.Enrollable) == 0 {
		t.Fatalf("%+v", methods)
	}
	for _, factor := range methods.Enrollable {
		if factor == "email-code" {
			t.Fatalf("email-code can be added: %v", methods.Enrollable)
		}
	}
}

func TestTheEmailSignInRoutesAreMissingUnlessEmailedCodesSignIn(t *testing.T) {
	parallel(t)

	client, _ := emailSigningIn(t, func(cfg *keyring.Config) { cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep() })
	b := browser(client, "Browser 1")

	askForCode(b, "taylor@example.test").AssertNotFound()
	typeCode(b, "12345678").AssertNotFound()
	b.GetJSON("/login").AssertJSONPath("props.emailSignIn", nil)
}

// signingInByEmailToo has emailed codes sign users in.
func signingInByEmailToo(cfg *keyring.Config) {
	cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
}

func TestGuessesAreCappedAtAnAddressAndItsAccountAtWhatTheirCodesCouldTake(t *testing.T) {
	parallel(t)

	k := signingInByEmail()
	client := newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Post("/guess", func(r *web.Request) *web.Response {
			var found *user
			if r.URL.Query().Get("user") != "" {
				var err error
				if found, err = (auth.ModelUsers[user]{}).FindForLogin(r, "taylor@example.test"); err != nil {
					return web.Fail(err)
				}
			}
			over, err := keyring.GuessingSignInForTest(r, r.URL.Query().Get("address"), found)
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]bool{"over": over})
		})
	}))
	createUser(t, client, "taylor@example.test")
	guess := func(address string, withUser bool) bool {
		query := "/guess?address=" + address
		if withUser {
			query += "&user=1"
		}

		return client.PostJSON(query, map[string]any{}).AssertOK().JSON[map[string]bool]()["over"]
	}

	// Three codes of five guesses each.
	for range 15 {
		if guess("taylor@example.test", true) {
			t.Fatal("refused before the cap")
		}
	}
	if !guess("taylor@example.test", true) || !guess("alias@example.test", true) || guess("alias@example.test", false) {
		t.Fatal("the cap isn't the address's and its account's")
	}

	b := browser(client, "Browser 1")
	askForCode(b, "taylor@example.test").AssertOK()
	typeCode(b, "00000000").AssertUnprocessable().AssertJSONPath("reason", "too_many_codes")
}

// The known browsers' codes and guesses count under keys no typed address
// can spell: with "|known" on the end of everyone else's, an address typed
// as "taylor@example.test|known" shared them.
func TestAStrangerAskingForCodesCantUseUpTheKnownBrowsersWhateverAddressTheyType(t *testing.T) {
	parallel(t)

	for _, typed := range []string{"taylor@example.test|known", "taylor@example.test"} {
		t.Run(typed, func(t *testing.T) {
			client, fake := emailSigningIn(t, func(cfg *keyring.Config) {
				cfg.Limits.GuestForms = 0
				cfg.Features.Devices = true
			})
			client.FreezeSecond()
			createUser(t, client, "taylor@example.test")
			owner := knownBrowser(t, client)
			stranger := browser(client, "Browser 2")

			for range 3 {
				askForCode(stranger, typed).AssertOK()
			}
			askForCode(stranger, typed).AssertStatus(429)

			askForCode(owner, "taylor@example.test").AssertOK()

			want := 1
			if typed == "taylor@example.test" {
				want = 4
			}
			if codes := codesTo(fake, "taylor@example.test"); len(codes) != want {
				t.Fatalf("%d codes were sent, want %d", len(codes), want)
			}

			// The PHP package's and the Rust crate's keys, so the ports
			// share counts in one cache.
			for counted, want := range map[string]int64{
				"email-code|sign-in-known|taylor@example.test": 1,
				"email-code|sign-in|" + typed:                  4,
			} {
				sum := sha1.Sum([]byte(counted))
				if sent, _, err := cache.Get[int64](client.Context(), "keyring-send:"+hex.EncodeToString(sum[:])); err != nil || sent != want {
					t.Errorf("%s counts %d (%v), want %d", counted, sent, err, want)
				}
			}
		})
	}
}

func TestAStrangerGuessingCantUseUpTheKnownBrowsersGuessesWithAnAddressTypedToLookLikeTheirs(t *testing.T) {
	parallel(t)

	k := signingInByEmail(func(cfg *keyring.Config) { cfg.Features.Devices = true })
	client := newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Post("/guess", func(r *web.Request) *web.Response {
			var found *user
			if r.URL.Query().Get("user") != "" {
				var err error
				if found, err = (auth.ModelUsers[user]{}).FindForLogin(r, "taylor@example.test"); err != nil {
					return web.Fail(err)
				}
			}
			over, err := keyring.GuessingSignInForTest(r, r.URL.Query().Get("address"), found)
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]bool{"over": over})
		})
	}))
	createUser(t, client, "taylor@example.test")
	owner := knownBrowser(t, client)
	stranger := browser(client, "Browser 2")
	guess := func(b *laraveltest.Client, query string) bool {
		return b.PostJSON("/guess?"+query, map[string]any{}).AssertOK().JSON[map[string]bool]()["over"]
	}
	typed := "address=" + url.QueryEscape("taylor@example.test|known")

	for range 15 {
		guess(stranger, typed)
	}
	if !guess(stranger, typed) {
		t.Fatal("the typed address's guesses aren't capped")
	}
	if guess(owner, "address="+url.QueryEscape("taylor@example.test")+"&user=1") {
		t.Fatal("the known browser's guesses were used up by an address typed to look like theirs")
	}
}

func TestAskingForCodesIsLimitedByTheIPAddressWithAnAccountOrWithout(t *testing.T) {
	parallel(t)

	client, fake := emailSigningIn(t)
	for _, email := range []string{"a@example.test", "c@example.test", "e@example.test", "g@example.test"} {
		createUser(t, client, email)
	}

	// Six presses a minute from one IP address, whichever addresses they
	// ask for: the seventh is refused before anything is looked up.
	for _, email := range []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test", "e@example.test", "f@example.test"} {
		askForCode(browser(client, "Browser "+email), email).AssertOK().AssertJSONPath("status", "code-sent")
	}
	askForCode(browser(client, "Browser g@example.test"), "g@example.test").AssertStatus(429)
	askForCode(browser(client, "Browser h@example.test"), "h@example.test").AssertStatus(429)

	if codes := codesTo(fake, "g@example.test"); len(codes) != 0 {
		t.Fatalf("%d codes were sent after the limit", len(codes))
	}
	for _, email := range []string{"a@example.test", "c@example.test", "e@example.test"} {
		if codes := codesTo(fake, email); len(codes) != 1 {
			t.Fatalf("%d codes were sent to %s, want 1", len(codes), email)
		}
	}
}

// countingUsers counts the users Keyring looks up by ID.
type countingUsers struct {
	auth.ModelUsers[user]
	finds *int
}

func (u countingUsers) Find(ctx context.Context, id string) (*user, error) {
	*u.finds++

	return u.ModelUsers.Find(ctx, id)
}

func TestTypingAnEmailedCodeLooksTheAccountUpOnlyInsideTheTimebox(t *testing.T) {
	finds, findsBefore := 0, -1
	keyring.OnStartingTimeboxForTest(t.Cleanup, func(context.Context) {
		if findsBefore < 0 {
			findsBefore = finds
		}
	})
	k := signingInByEmail().FindUsersWith(countingUsers{finds: &finds})
	client := newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Post("/guess", func(r *web.Request) *web.Response {
			_, err := keyring.GuessingSignInForTest[user](r, r.URL.Query().Get("address"), nil)
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(map[string]any{})
		})
	}))
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "ada@example.test")

	typed := func(b *laraveltest.Client, code, reason string) {
		t.Helper()
		finds, findsBefore = 0, -1
		typeCode(b, code).AssertUnprocessable().AssertJSONPath("reason", reason)
		if findsBefore != 0 {
			t.Fatalf("answering %s looked up %d users before the timebox", reason, findsBefore)
		}
	}

	// A wrong guess, with an account and without.
	for _, email := range []string{"taylor@example.test", "nobody@example.test"} {
		b := browser(client, "Browser "+email)
		askForCode(b, email).AssertOK()
		typed(b, "00000000", "invalid_credentials")
	}

	// The address out of guesses across sign ins, with an account and
	// without.
	for _, email := range []string{"ada@example.test", "someone@example.test"} {
		for range 15 {
			client.PostJSON("/guess?address="+email, map[string]any{}).AssertOK()
		}
		b := browser(client, "Browser "+email)
		askForCode(b, email).AssertOK()
		typed(b, "00000000", "too_many_codes")
		typeCode(b, "00000000").AssertUnprocessable().AssertJSONPath("reason", "expired")
	}
}

func TestAnUnverifiedAccountWithAnyWayInStoredIsSentNoCodeAndCantSignInByEmail(t *testing.T) {
	parallel(t)

	for _, factor := range []string{"sso", "passkey", "totp"} {
		t.Run(factor, func(t *testing.T) {
			client, fake := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
			stored := createUserWithoutPassword(t, client, "ada@example.test", true)
			addStep(t, client, stored, factor, nil, 30)

			askForCode(browser(client, "Browser 1"), "ada@example.test").AssertOK().AssertJSONPath("status", "code-sent")
			if codes := codesTo(fake, "ada@example.test"); len(codes) != 0 {
				t.Fatalf("%d codes were sent", len(codes))
			}

			// One stored after the code was sent is checked again as it's
			// typed.
			later := createUserWithoutPassword(t, client, "grace@example.test", true)
			b := browser(client, "Browser 2")
			askForCode(b, "grace@example.test").AssertOK()
			sent := latestCode(t, fake, "grace@example.test")
			addStep(t, client, later, factor, nil, 30)

			typeCode(b, sent).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
			if signedIn(t, b) {
				t.Fatal("the browser signed in")
			}
			if verifiedAt(t, client, "grace@example.test") != nil {
				t.Fatal("the address was verified")
			}
		})
	}
}

func TestAnUnverifiedAccountWhoseOnlyRowIsAnEmailedCodeStillSignsInByEmail(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
	id := createUserWithoutPassword(t, client, "ada@example.test", true)
	// Left from when emailed codes were a step: it counts for nothing.
	addStep(t, client, id, "email-code", nil, 30)
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "ada@example.test")).AssertOK().AssertJSONPath("status", "authenticated")

	if verifiedAt(t, client, "ada@example.test") == nil {
		t.Fatal("the address wasn't verified")
	}
}

func TestUnderTwoFactorsIfEnrolledAnEmailSignInDoesntStandInForTheApp(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, signingInByEmail().Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		return keyring.RequireFactors(2).IfEnrolled()
	}))
	id := createUserWithoutPassword(t, client, "taylor@example.test", false)
	addAppAgo(t, client, id, 30)
	b := browser(client, "Browser 1")

	askForCode(b, "taylor@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertStatus(202).AssertJSONPath("page", "challenge")
	if signedIn(t, b) {
		t.Fatal("the emailed code alone signed in")
	}
	b.GetJSON("/login/challenge").AssertJSONPath("props.factor", "totp")
	answer(b, "totp", code(client, 0)).AssertOK().AssertJSONPath("status", "authenticated")

	if !signedIn(t, b) {
		t.Fatal("the browser isn't signed in")
	}
}

func TestAWayInStoredAfterTheAccountWasLookedUpLeavesItUnverifiedAndRefusesTheCode(t *testing.T) {
	parallel(t)

	var client *laraveltest.Client
	racing := false
	// Whoever registered the address saves a passkey from their own
	// session after the account passed the check, and before the code
	// verifies the address.
	k := registering(registrar{}, signingInByEmailToo).AllowSignInWhen(func(ctx context.Context, u *user) bool {
		if racing {
			racing = false
			addStep(t, client, u.ID, "passkey", nil, 0)
		}

		return true
	})
	client, fake := emailSigningInWith(t, k)
	createUserWithoutPassword(t, client, "ada@example.test", true)
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	racing = true
	sent := latestCode(t, fake, "ada@example.test")
	typeCode(b, sent).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")

	if signedIn(t, b) {
		t.Fatal("the browser signed in")
	}
	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Fatal("the address was verified")
	}
	// The refused code was the first guess, and the sign in carries on as
	// after a wrong code: four more run out.
	typeCode(b, sent).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
	for guess := range 3 {
		typeCode(b, "0000000"+strconv.Itoa(guess+1)).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
	}
	typeCode(b, "00000000").AssertUnprocessable().AssertJSONPath("reason", "too_many_codes")
}

func TestGuessesAtASignInWhoseAccountCantUseItAnyMoreRunOutAsWithNoAccount(t *testing.T) {
	parallel(t)

	client, _ := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
	id := createUserWithoutPassword(t, client, "ada@example.test", true)
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	addStep(t, client, id, "passkey", nil, 0)
	for guess := range 5 {
		typeCode(b, "0000000"+strconv.Itoa(guess+1)).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
	}
	typeCode(b, "00000000").AssertUnprocessable().AssertJSONPath("reason", "too_many_codes")
}

func TestAnAddressVerifiedAfterTheAccountWasLookedUpSignsInWithoutVerifyingAgain(t *testing.T) {
	parallel(t)

	var client *laraveltest.Client
	racing := false
	k := registering(registrar{}, signingInByEmailToo).AllowSignInWhen(func(ctx context.Context, u *user) bool {
		if racing {
			racing = false
			if _, err := db.Table("users").Where("id", "=", u.ID).Update(client.Context(), db.Values{"email_verified_at": date.Now(client.Context()).UTC()}); err != nil {
				t.Fatal(err)
			}
		}

		return true
	})
	client, fake := emailSigningInWith(t, k)
	createUserWithoutPassword(t, client, "ada@example.test", true)
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	racing = true
	typeCode(b, latestCode(t, fake, "ada@example.test")).AssertOK().AssertJSONPath("status", "authenticated")

	if !signedIn(t, b) {
		t.Fatal("the browser isn't signed in")
	}
}

func TestVerifyingByEmailCancelsAnEmailChangeWhoeverRegisteredTheAddressAskedFor(t *testing.T) {
	parallel(t)

	client, fake := emailSigningInWith(t, registering(registrar{}, signingInByEmailToo))
	id := createUserWithoutPassword(t, client, "ada@example.test", true)
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_pending_changes").Insert(client.Context(), db.Values{
		"id": "01pending00000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"attribute": "email", "value": "encrypted", "confirm_token": "c", "revert_token": "r",
		"expires_at": now.Add(time.Hour), "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	typeCode(b, latestCode(t, fake, "ada@example.test")).AssertOK()

	cancelled, err := db.Table("keyring_pending_changes").WhereNotNull("cancelled_at").Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if cancelled != 1 {
		t.Fatalf("%d changes were cancelled, want 1", cancelled)
	}
	if verifiedAt(t, client, "ada@example.test") == nil {
		t.Fatal("the address wasn't verified")
	}
}

// A confirmed email change that lands after the code's account was looked
// up, and before the code signs in: the code went to the old address, so
// whoever holds it doesn't sign in as the new one. The guess counts, as one
// at a sign in the account can't use does.
func TestACodeForAnAddressTheAccountMovedFromIsRefusedAndCountsAGuess(t *testing.T) {
	parallel(t)

	for _, tt := range []struct {
		name       string
		unverified bool
		link       bool
	}{
		{"verified, typed", false, false},
		{"verified, from the link", false, true},
		{"unverified, typed", true, false},
		{"unverified, from the link", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var client *laraveltest.Client
			racing := false
			k := registering(registrar{}, func(cfg *keyring.Config) {
				cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn().WithLink()
			}).AllowSignInWhen(func(ctx context.Context, u *user) bool {
				if racing {
					racing = false
					if _, err := db.Table("users").Where("id", "=", u.ID).Update(client.Context(), db.Values{"email": "theirs@example.test", "email_verified_at": date.Now(client.Context()).UTC()}); err != nil {
						t.Fatal(err)
					}
				}

				return true
			})
			client, fake := emailSigningInWith(t, k)
			id := createUserWithoutPassword(t, client, "taylor@example.test", tt.unverified)
			b := browser(client, "Browser 1")

			askForCode(b, "taylor@example.test").AssertOK()
			link, sent := sentLink(t, fake)
			b.GetJSON(link).AssertOK().AssertJSONPath("props.code", sent)
			racing = true
			answer := typeCode
			if tt.link {
				answer = pressed
			}
			answer(b, sent).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")

			if signedIn(t, b) {
				t.Fatal("the browser signed in")
			}
			sessions, err := db.Table("keyring_sessions").Where("user_id", "=", strconv.FormatInt(id, 10)).Count(client.Context())
			if err != nil {
				t.Fatal(err)
			}
			if sessions != 0 {
				t.Fatalf("%d sessions were registered, want none", sessions)
			}
			if addressOf(t, client, id) != "theirs@example.test" {
				t.Fatal("the address changed back")
			}
			// The refused code was the first guess: four more run out.
			for guess := range 4 {
				typeCode(b, "0000000"+strconv.Itoa(guess+1)).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")
			}
			typeCode(b, "00000000").AssertUnprocessable().AssertJSONPath("reason", "too_many_codes")
		})
	}
}

func TestACodeForAnAddressTheAccountMovedFromLeavesAnEmailChangeWaitingAlone(t *testing.T) {
	parallel(t)

	var client *laraveltest.Client
	racing := false
	k := registering(registrar{}, signingInByEmailToo).AllowSignInWhen(func(ctx context.Context, u *user) bool {
		if racing {
			racing = false
			if _, err := db.Table("users").Where("id", "=", u.ID).Update(client.Context(), db.Values{"email": "moved@example.test"}); err != nil {
				t.Fatal(err)
			}
		}

		return true
	})
	client, fake := emailSigningInWith(t, k)
	id := createUserWithoutPassword(t, client, "ada@example.test", true)
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_pending_changes").Insert(client.Context(), db.Values{
		"id": "01pending00000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"attribute": "email", "value": "encrypted", "confirm_token": "c", "revert_token": "r",
		"expires_at": now.Add(time.Hour), "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	askForCode(b, "ada@example.test").AssertOK()
	racing = true
	typeCode(b, latestCode(t, fake, "ada@example.test")).AssertUnprocessable()

	cancelled, err := db.Table("keyring_pending_changes").WhereNotNull("cancelled_at").Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if cancelled != 0 {
		t.Fatalf("%d changes were cancelled, want none", cancelled)
	}
	if verifiedAt(t, client, "moved@example.test") != nil {
		t.Fatal("the address was verified")
	}
}
