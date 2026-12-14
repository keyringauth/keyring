package keyring_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/cookie"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Factors that send a code when asked for one: emailed codes, a step after
// the password that's never a second factor, and the application's own,
// such as a text message, sent through its sender.

// texts is a code factor's sender that keeps what it's asked to send, and
// makes a new sign-in method from the phone given, as an application's
// text messages would.
type texts struct {
	mu   sync.Mutex
	sent []textSent
	fail error
}

type textSent struct {
	to   keyring.CodeRecipient
	code string
}

func (s *texts) Deliver(_ context.Context, _ *user, to keyring.CodeRecipient, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.sent = append(s.sent, textSent{to: to, code: code})

	return nil
}

func (s *texts) NewAuthenticator(_ context.Context, _ *user, input map[string]any) (keyring.NewCodeAuthenticator, error) {
	phone, _ := input["phone"].(string)
	if phone == "" {
		return keyring.NewCodeAuthenticator{}, &web.InputError{Fields: validation.Errors{{Field: "phone", Messages: []string{"The phone field is required."}}}}
	}

	return keyring.NewCodeAuthenticator{Secret: &phone, Meta: keyring.Meta{{Key: "country", Value: "GB"}}}, nil
}

// to is what was sent to the phone, oldest first.
func (s *texts) to(phone string) []textSent {
	s.mu.Lock()
	defer s.mu.Unlock()
	var found []textSent
	for _, sent := range s.sent {
		if sent.to.Secret != nil && *sent.to.Secret == phone {
			found = append(found, sent)
		}
	}

	return found
}

// latest is the last code sent to the phone.
func (s *texts) latest(t testing.TB, phone string) string {
	t.Helper()

	sent := s.to(phone)
	if len(sent) == 0 {
		t.Fatalf("nothing was sent to %s", phone)
	}

	return sent[len(sent)-1].code
}

// coding is an application with emailed codes and the code factor text,
// sent through sender as a step to an address of its own unless factor
// changes it, managing sign-in methods, with the routes managing has.
func coding(t testing.TB, sender *texts, factor func(f *keyring.CodeFactor[user]), configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	return codingWith(t, nil, sender, factor, configure...)
}

// codingWith is coding with options of a test's own.
func codingWith(t testing.TB, options []laraveltest.Option, sender *texts, factor func(f *keyring.CodeFactor[user]), configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	text := keyring.CodeFactor[user]{Key: "text", DefaultName: "Text message", Sender: sender, SentToAnAddress: true}
	if factor != nil {
		factor(&text)
	}
	k := quick(append([]func(cfg *keyring.Config){managingAuthenticators, func(cfg *keyring.Config) {
		cfg.Limits.Forms = 0
		cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()
	}}, configure...)...).AddCodeFactor(text)

	client := newApp(t, k, append(options, webRoutes(func(route *routing.Router) {
		route.Post("/sign-in-with-password", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInForTest(r, found); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Post("/sign-in-at-aal2", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInProvingForTest(r, found, r.URL.Query().Get("totp")); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
		route.Get("/methods", func(r *web.Request) *web.Response {
			methods, err := keyring.From[user](r).SignInMethods(r, auth.User[user](r))
			if err != nil {
				return web.Fail(err)
			}

			return web.JSON(methods)
		})
		route.Get("/attempt-id", func(r *web.Request) *web.Response {
			id, err := keyring.LoginAttemptIDForTest[user](r)
			if err != nil {
				return web.Fail(err)
			}

			return web.Text(id)
		})
	}))...)

	return client, mailtest.New(client)
}

// spentElsewhere spends the code the browser's sign in was sent for, as a
// request answering it with the same code at the same moment would, which
// leaves the code itself where it is.
func spentElsewhere(t testing.TB, client *laraveltest.Client, b *laraveltest.Client, factor string) {
	t.Helper()

	owner := "attempt|" + factor + "|" + b.GetJSON("/attempt-id").AssertOK().Body
	stored, found, err := cache.Get[string](client.Context(), "keyring:sent:"+sha1Hex(owner))
	if err != nil || !found {
		t.Fatalf("no code was kept (%v)", err)
	}
	var sent struct {
		Hash      string `json:"hash"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(stored), &sent); err != nil {
		t.Fatal(err)
	}
	key := "keyring:spent:" + sha1Hex(owner+"|"+sent.Hash+"|"+strconv.FormatInt(sent.ExpiresAt, 10))
	if added, err := cache.Add(client.Context(), key, true, time.Hour); err != nil || !added {
		t.Fatalf("the code couldn't be spent (%v)", err)
	}
}

// codesTo are the codes emailed to the address, oldest first.
func codesTo(fake *mailtest.Fake, address string) []keyring.VerificationCode {
	var codes []keyring.VerificationCode
	for _, sent := range fake.Sent[keyring.VerificationCode]() {
		if sent.HasTo(address) {
			codes = append(codes, sent.Mailable)
		}
	}

	return codes
}

// latestCode is the last code emailed to the address.
func latestCode(t testing.TB, fake *mailtest.Fake, address string) string {
	t.Helper()

	codes := codesTo(fake, address)
	if len(codes) == 0 {
		t.Fatalf("no code was emailed to %s", address)
	}

	return codes[len(codes)-1].Code
}

// addStep gives the user a confirmed sign-in method of a code factor, with
// a secret, added daysAgo days ago, and returns its ID.
func addStep(t testing.TB, client *laraveltest.Client, id int64, factor string, secret *string, daysAgo int) string {
	t.Helper()

	at := date.Now(client.Context()).UTC().Truncate(time.Second).AddDate(0, 0, -daysAgo)
	row := strings.ToLower(str.ULID())
	values := db.Values{
		"id": row, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": factor, "name": factor, "confirmed_at": at, "created_at": at, "updated_at": at,
	}
	if secret != nil {
		encrypted, err := crypt.EncryptString(client.Context(), *secret)
		if err != nil {
			t.Fatal(err)
		}
		values["secret"] = encrypted
	}
	if err := db.Table("keyring_authenticators").Insert(client.Context(), values); err != nil {
		t.Fatal(err)
	}

	return row
}

// wrongCode is a code that isn't code.
func wrongCode(code string) string {
	if code == "00000000" {
		return "11111111"
	}

	return "00000000"
}

// sha1Hex is SHA-1 in hex, as the PHP package's SentCodes keys an owner.
func sha1Hex(text string) string {
	sum := sha1.Sum([]byte(text))

	return hex.EncodeToString(sum[:])
}

func TestAnEmailedCodeIsSentAndKeptAsThePHPPackageKeepsIt(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	// No password: an emailed code isn't a factor, and goes to the
	// account's own address.
	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK().
		AssertJSONPath("status", "enrollment-started").AssertJSONPath("factor", "email-code").
		AssertJSONPath("enrollment.length", float64(8)).AssertJSONPath("enrollment.sent", true)

	codes := codesTo(fake, "taylor@example.test")
	if len(codes) != 1 || !codes[0].Enrolling || codes[0].Minutes != 10 || !regexp.MustCompile(`^\d{8}$`).MatchString(codes[0].Code) {
		t.Fatalf("%d codes were emailed", len(codes))
	}

	// keyring:sent:sha1(owner), the JSON SentCodes keeps, with the code's
	// keyed hash under the current key.
	stored, found, err := cache.Get[string](client.Context(), "keyring:sent:"+sha1Hex(`enrollment|email-code|App\Models\User:`+strconv.FormatInt(id, 10)))
	if err != nil || !found {
		t.Fatalf("no code was kept (%v)", err)
	}
	encrypter, _ := crypt.From(client.Context())
	hashed := keyring.KeyedHashForTest(encrypter.Keys()[0], "one-time-codes", "email-code|"+codes[0].Code)
	expires := client.Now().Unix() + 600
	if !regexp.MustCompile(`^\{"hash":"` + hashed + `","expires_at":` + strconv.FormatInt(expires, 10) + `,"for":"[A-Za-z0-9]{40}"\}$`).MatchString(stored) {
		t.Fatalf("the code is kept as %s", stored)
	}

	added := b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": codes[0].Code}).AssertOK().JSON[map[string]any]()
	authenticator, _ := added["authenticator"].(map[string]any)
	if authenticator["factor"] != "email-code" || authenticator["name"] != "Email" || authenticator["hint"] != "t•••@example.test" || authenticator["lastUsedAt"] != nil {
		t.Fatalf("%v", added)
	}
	if _, has := added["recoveryCodes"]; has {
		t.Fatalf("an emailed code came with recovery codes: %v", added)
	}
	row := rowOf(t, client, id, "email-code")
	if row.Secret != nil || row.Meta != nil || row.Name != "Email" {
		t.Fatalf("%+v", row)
	}
	types := loggedTypes(t, client)
	if count(types, "authenticator_added") != 1 || count(types, "recovery_codes_generated") != 0 {
		t.Fatalf("%v", types)
	}
	// The code was spent.
	if _, found, _ := cache.Get[string](client.Context(), "keyring:sent:"+sha1Hex(`enrollment|email-code|App\Models\User:`+strconv.FormatInt(id, 10))); found {
		t.Fatal("the code is still kept")
	}
}

func TestAPasswordAndAnEmailedCodeSignInAtAAL1(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	step := addStep(t, client, id, "email-code", nil, 0)
	events := eventtest.New(client, eventtest.Only(keyring.FactorChallenged[user]{}))
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	page := b.GetJSON("/login/challenge").AssertOK()
	page.AssertJSONPath("props.factor", "email-code").AssertJSONPath("props.authenticator.hint", "t•••@example.test").
		AssertJSONPath("props.challenge.length", float64(8)).AssertJSONPath("props.challenge.sent", false).AssertJSONPath("props.challenge.expiresAt", nil)
	// Showing the page sends nothing, and says it was shown.
	if len(codesTo(fake, "taylor@example.test")) != 0 {
		t.Fatal("showing the page sent a code")
	}
	events.AssertDispatched(func(e keyring.FactorChallenged[user]) bool {
		return e.Purpose == "login" && e.Factor == "email-code" && e.AuthenticatorID == step && e.User.ID == id
	})

	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK().
		AssertJSONPath("status", "code-sent").AssertJSONPath("message", "We sent you a new code.")
	codes := codesTo(fake, "taylor@example.test")
	if len(codes) != 1 || codes[0].Enrolling || codes[0].Minutes != 10 {
		t.Fatalf("%d codes were emailed", len(codes))
	}
	b.GetJSON("/login/challenge/email-code").AssertJSONPath("props.challenge.sent", true)

	answer(b, "email-code", wrongCode(codes[0].Code)).AssertUnprocessable().AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	answer(b, "email-code", codes[0].Code[:4]+" - "+codes[0].Code[4:]).AssertOK()

	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].Assurance != 1 {
		t.Fatalf("%+v", rows)
	}
	if used := authenticatorOf(t, client, step); used.LastUsedAt == nil {
		t.Fatal("the code didn't mark the method used")
	}
	// A code only works for the sign in it was sent for.
	next := browser(client, "Browser 2")
	passwordStep(t, next, "taylor@example.test")
	answer(next, "email-code", codes[0].Code).AssertUnprocessable()
	// And once: one another request has just spent, as two answers sent
	// at once would, is refused, though it's still there to compare.
	next.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	spentElsewhere(t, client, next, "email-code")
	answer(next, "email-code", latestCode(t, fake, "taylor@example.test")).AssertUnprocessable()
	if signedIn(t, next) {
		t.Fatal("a spent code signed the browser in")
	}
}

func TestFiveWrongCodesAcrossNewCodesEndTheSignIn(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil, func(cfg *keyring.Config) { cfg.Limits.PerAccount, cfg.Limits.Codes = 100, 10 })
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	for guess := 1; guess <= 5; guess++ {
		b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
		code := latestCode(t, fake, "taylor@example.test")
		res := answer(b, "email-code", wrongCode(code)).AssertUnprocessable()
		if guess == 5 {
			res.AssertJSONPath("errors.code.0", "Too many wrong codes. Please start again.")
		}
	}

	// Out of guesses, the right code, a new code and the page all start
	// again, and no code is sent.
	answer(b, "email-code", latestCode(t, fake, "taylor@example.test")).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "Too many wrong codes. Please start again.")
	b.GetJSON("/login/challenge").AssertUnprocessable().AssertJSONPath("page", "login")
	if sent := len(codesTo(fake, "taylor@example.test")); sent != 5 {
		t.Fatalf("%d codes were sent", sent)
	}
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertUnprocessable().AssertJSONPath("page", "login")
}

func TestACopyOfTheSessionFromBeforeItRanOutOfGuessesIsSentNothing(t *testing.T) {
	parallel(t)

	// On the cookie driver, a copy of the session is a copy of what it
	// held: the sign in as it was before its guesses ran out.
	client, fake := codingWith(t, []laraveltest.Option{laraveltest.Env(map[string]string{"SESSION_DRIVER": "cookie"})},
		&texts{}, nil, func(cfg *keyring.Config) { cfg.Limits.PerAccount = 100 })
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertStatus(202)
	copied := copyOf(t, client, b.GetJSON("/login/challenge").Cookie(sessionCookie(client)), "Browser 1")

	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	for range 5 {
		answer(b, "email-code", wrongCode(latestCode(t, fake, "taylor@example.test"))).AssertUnprocessable()
	}

	// The copy doesn't know, but the guesses are the server's.
	copied.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "Too many wrong codes. Please start again.")
	if sent := len(codesTo(fake, "taylor@example.test")); sent != 1 {
		t.Fatalf("%d codes were sent", sent)
	}
}

func TestAnAccountIsSentThreeCodesInHalfAnHourInEachBucket(t *testing.T) {
	parallel(t)

	// Longer than the step-up's sixteen minutes, so every bucket is still
	// full when the next is used.
	client, fake := coding(t, &texts{}, nil, withDevices, func(cfg *keyring.Config) { cfg.Limits.CodesPer = 30 * time.Minute })
	id := createUser(t, client, "taylor@example.test")

	// A browser the owner signed in from before, which keeps its device.
	owner := browser(client, "Owner")
	signIn(owner, "taylor@example.test", password).AssertOK()
	owner.PostJSON("/logout", map[string]any{}).AssertNoContent()
	addStep(t, client, id, "email-code", nil, 0)

	for range 3 {
		stranger := browser(client, "Stranger")
		passwordStep(t, stranger, "taylor@example.test")
		stranger.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	}
	stranger := browser(client, "Stranger")
	passwordStep(t, stranger, "taylor@example.test")
	refused := stranger.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertStatus(429)
	if message, _ := refused.JSON[map[string]any]()["errors"].(map[string]any)["code"].([]any)[0].(string); !strings.HasPrefix(message, "Too many login attempts. Please try again in ") {
		t.Fatalf("%v", refused.JSON[map[string]any]())
	}

	// The owner's browser has three of its own.
	passwordStep(t, owner, "taylor@example.test")
	for range 3 {
		owner.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	}
	owner.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertStatus(429)
	answer(owner, "email-code", latestCode(t, fake, "taylor@example.test")).AssertOK()

	// And a step-up is signed in: three more, shared with adding a method
	// that sends one.
	client.Travel(16 * time.Minute)
	owner.DeleteJSON("/user/sessions", map[string]any{}).AssertStatus(423)
	owner.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202)
	for range 2 {
		owner.PostJSON("/confirm/email-code/send", map[string]any{}).AssertOK()
	}
	owner.PostJSON("/confirm/email-code", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}).AssertOK()
	owner.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	owner.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertStatus(429)
	if sent := len(codesTo(fake, "taylor@example.test")); sent != 9 {
		t.Fatalf("%d codes were sent", sent)
	}

	// Half an hour on, a stranger is sent one again.
	client.Travel(14*time.Minute + time.Second)
	later := browser(client, "Later")
	passwordStep(t, later, "taylor@example.test")
	later.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
}

func TestWithoutDevicesABrowserThatFinishedASignInHasCodesOfItsOwn(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	createUser(t, client, "abigail@example.test")

	owner := browser(client, "Owner")
	signIn(owner, "taylor@example.test", password).AssertOK()
	owner.PostJSON("/logout", map[string]any{}).AssertNoContent()
	theirs := browser(client, "Theirs")
	signIn(theirs, "abigail@example.test", password).AssertOK()
	theirs.PostJSON("/logout", map[string]any{}).AssertNoContent()
	addStep(t, client, id, "email-code", nil, 0)

	for range 3 {
		stranger := browser(client, "Stranger")
		passwordStep(t, stranger, "taylor@example.test")
		stranger.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	}

	// Someone else's proof is no proof for this account.
	passwordStep(t, theirs, "taylor@example.test")
	theirs.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertStatus(429)

	// Nor is one made up, or one that isn't encrypted.
	encrypter, _ := crypt.From(client.Context())
	made, _ := crypt.EncryptString(client.Context(), `{"account":"user:App\\Models\\User:`+strconv.FormatInt(id, 10)+`","at":"1"}`)
	for _, proof := range []string{made, "not encrypted"} {
		holder := browser(client, "Holder")
		holder.SetCookie("known_browser", cookie.Encrypt(encrypter, "known_browser", proof))
		passwordStep(t, holder, "taylor@example.test")
		holder.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertStatus(429)
	}

	passwordStep(t, owner, "taylor@example.test")
	owner.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	answer(owner, "email-code", latestCode(t, fake, "taylor@example.test")).AssertOK()
}

func TestSendsAtOnceGetExactlyTheLimit(t *testing.T) {
	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	var browsers []*laraveltest.Client
	for range 6 {
		b := browser(client, "Stranger")
		passwordStep(t, b, "taylor@example.test")
		browsers = append(browsers, b)
	}

	statuses := make(chan int, len(browsers))
	var wg sync.WaitGroup
	for _, b := range browsers {
		wg.Go(func() {
			statuses <- b.PostJSON("/login/challenge/email-code/send", map[string]any{}).Status
		})
	}
	wg.Wait()
	close(statuses)

	sent := 0
	for status := range statuses {
		if status == 200 {
			sent++
		}
	}
	if sent != 3 || len(codesTo(fake, "taylor@example.test")) != 3 {
		t.Fatalf("%d sends went through, want 3", sent)
	}
}

func TestTheApplicationsCodeFactorIsAddedWithThePasswordAndSignsInThroughItsSender(t *testing.T) {
	parallel(t)

	sender := &texts{}
	client, _ := coding(t, sender, nil)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	// A step to an address of its own takes the password to add, as a
	// first second factor does, before anything is sent.
	assertErrorOn(t, b.PostJSON("/user/authenticators/text", map[string]any{"phone": "+44 1"}), "password", "Enter your password to add this sign-in method.")
	assertErrorOn(t, b.PostJSON("/user/authenticators/text", map[string]any{"password": password}), "phone", "The phone field is required.")
	if len(sender.sent) != 0 {
		t.Fatal("a code was sent")
	}

	b.PostJSON("/user/authenticators/text", map[string]any{"phone": "+44 1", "password": password, "name": "Mobile"}).AssertOK().
		AssertJSONPath("enrollment", map[string]any{"length": float64(8), "sent": true})
	sent := sender.to("+44 1")
	if len(sent) != 1 || !sent[0].to.Enrolling || sent[0].to.ID != "" || sent[0].to.Name != "Mobile" || sent[0].to.ExpiresIn != 10*time.Minute {
		t.Fatalf("%+v", sent)
	}

	added := b.PostJSON("/user/authenticators/text/confirm", map[string]any{"code": sent[0].code}).AssertOK().JSON[map[string]any]()
	if authenticator, _ := added["authenticator"].(map[string]any); authenticator["factor"] != "text" || authenticator["name"] != "Mobile" {
		t.Fatalf("%v", added)
	}
	if _, has := added["recoveryCodes"]; has {
		t.Fatalf("a step came with recovery codes: %v", added)
	}
	row := rowOf(t, client, id, "text")
	if decrypted(t, client, row.Secret) != "+44 1" || row.Meta == nil || *row.Meta != `{"country":"GB"}` {
		t.Fatalf("%+v", row)
	}

	// Added with the password, so asked for at once, sent to the number.
	next := browser(client, "Browser 2")
	passwordStep(t, next, "taylor@example.test")
	next.GetJSON("/login/challenge").AssertJSONPath("props.factor", "text").AssertJSONPath("props.challenge.sent", false)
	next.PostJSON("/login/challenge/text/send", map[string]any{}).AssertOK()
	last := sender.to("+44 1")[1]
	if last.to.Enrolling || last.to.ID != row.ID || last.to.Secret == nil || len(last.to.Meta) != 1 {
		t.Fatalf("%+v", last)
	}
	answer(next, "text", last.code).AssertOK()
	if rows := sessionRows(t, client); rows[len(rows)-1].Assurance != 1 {
		t.Fatalf("a step raised the level: %+v", rows)
	}
}

func TestAStepToAnAddressOfItsOwnAddedWithoutThePasswordWaitsToBeEstablished(t *testing.T) {
	parallel(t)

	sender := &texts{}
	client, _ := coding(t, sender, nil)
	id := createUser(t, client, "taylor@example.test")
	// An app the account has counted on for a while: adding takes no
	// password.
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)

	b.PostJSON("/user/authenticators/text", map[string]any{"phone": "+44 2"}).AssertOK()
	b.PostJSON("/user/authenticators/text/confirm", map[string]any{"code": sender.latest(t, "+44 2")}).AssertOK()
	if row := rowOf(t, client, id, "text"); row.Meta == nil || *row.Meta != `{"country":"GB","added_without_password":true}` {
		t.Fatalf("%+v", row)
	}

	// The app is asked for, and the step isn't offered beside it.
	next := browser(client, "Browser 2")
	passwordStep(t, next, "taylor@example.test")
	next.GetJSON("/login/challenge").AssertJSONPath("props.factor", "totp").AssertJSONPath("props.alternatives", []any{})
	next.PostJSON("/login/challenge/text/send", map[string]any{}).AssertNotFound()
}

func TestAnEstablishedStepToAnAddressOfItsOwnIsFrozenLikeAFactor(t *testing.T) {
	parallel(t)

	phone := "+44 3"
	client, _ := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	text := addStep(t, client, id, "text", &phone, 30)
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)
	// A new app freezes what the account counts on.
	secret := beganApp(t, b, map[string]any{})
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 1)}).AssertOK()

	b.DeleteJSON("/user/authenticators/"+text, map[string]any{}).AssertUnprocessable().AssertJSONPath("frozen.reason", "new-authenticator")
	if row := rowOf(t, client, id, "text"); row.ID != text {
		t.Fatalf("%+v", row)
	}
}

func TestACodeOnlyProvesTheMethodItWasSentTo(t *testing.T) {
	parallel(t)

	sender := &texts{}
	client, _ := coding(t, sender, func(f *keyring.CodeFactor[user]) { f.SentToAnAddress = false })
	id := createUser(t, client, "taylor@example.test")
	first, second := "+44 4", "+44 5"
	one := addStep(t, client, id, "text", &first, 30)
	two := addStep(t, client, id, "text", &second, 30)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// Two of them, and none named or shown: no telling which is meant.
	b.PostJSON("/login/challenge/text/send", map[string]any{}).AssertNotFound()
	b.PostJSON("/login/challenge/text/send", map[string]any{"authenticator": one}).AssertOK()
	code := sender.latest(t, first)

	b.PostJSON("/login/challenge/text", map[string]any{"code": code, "authenticator": two}).AssertUnprocessable()
	b.PostJSON("/login/challenge/text", map[string]any{"code": code, "authenticator": one}).AssertOK()
}

func TestASendersFailureFailsTheRequest(t *testing.T) {
	parallel(t)

	sender := &texts{fail: errors.New("the gateway is down")}
	client, _ := coding(t, sender, nil)
	id := createUser(t, client, "taylor@example.test")
	phone := "+44 6"
	addStep(t, client, id, "text", &phone, 30)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.PostJSON("/login/challenge/text/send", map[string]any{}).AssertStatus(500)
	client.AssertReported(sender.fail)
}

func TestAnEnrollmentRunsOutOfGuessesAndItsCodeAfterTenMinutes(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	client.Travel(10*time.Minute + 2*time.Second)
	assertErrorOn(t, b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}), "code", "That didn't work. Check it and try again.")

	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	code := latestCode(t, fake, "taylor@example.test")
	// The code that ran out wasn't a guess: five more are.
	for range 4 {
		assertErrorOn(t, b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": wrongCode(code)}), "code", "That didn't work. Check it and try again.")
	}
	assertErrorOn(t, b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": wrongCode(code)}), "code", "Too many wrong codes. Please try again in 15 minutes.")
	// The last guess forgot the code.
	if _, found, _ := cache.Get[string](client.Context(), "keyring:sent:"+sha1Hex(`enrollment|email-code|App\Models\User:`+strconv.FormatInt(id, 10))); found {
		t.Fatal("the code is still kept")
	}
	assertErrorOn(t, b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": code}), "code", "Too many wrong codes. Please try again in 15 minutes.")
	// Beginning again keeps the count, and sends nothing.
	assertErrorOn(t, b.PostJSON("/user/authenticators/email-code", map[string]any{}), "code", "Too many wrong codes. Please try again in 15 minutes.")
	if sent := len(codesTo(fake, "taylor@example.test")); sent != 2 {
		t.Fatalf("%d codes were sent", sent)
	}
	if refused := count(loggedTypes(t, client), "enrollment_refused"); refused != 7 {
		t.Fatalf("%d refusals were logged", refused)
	}
}

func TestACodeOnlyConfirmsTheEnrollmentItWasSentFor(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	first := withPassword(t, client)
	second := withPassword(t, client)

	// The second begins after the first, and its code replaces the first's.
	first.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	second.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	code := latestCode(t, fake, "taylor@example.test")

	assertErrorOn(t, first.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": code}), "code", "That didn't work. Check it and try again.")
	if rows := managedRows(t, client, id); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
	second.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": code}).AssertOK()
}

func TestAOnePerUserFactorIsntBegunWhileTheFreezeHoldsTheOldOne(t *testing.T) {
	parallel(t)

	sender := &texts{}
	phone := "+44 7"
	client, _ := coding(t, sender, func(f *keyring.CodeFactor[user]) { f.OnePerUser = true })
	id := createUser(t, client, "taylor@example.test")
	text := addStep(t, client, id, "text", &phone, 30)
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)
	// A new app freezes what the account counts on.
	secret := beganApp(t, b, map[string]any{})
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 1)}).AssertOK()

	// Refused before a code is sent to the new number.
	b.PostJSON("/user/authenticators/text", map[string]any{"phone": "+44 8", "password": password}).AssertUnprocessable().
		AssertJSONPath("frozen.reason", "new-authenticator")
	if sent := len(sender.to("+44 8")); sent != 0 {
		t.Fatalf("%d texts were sent", sent)
	}
	if row := rowOf(t, client, id, "text"); row.ID != text {
		t.Fatalf("%+v", row)
	}
}

func TestACodeFactorsProofOptionsAreRefusedOnTheProof(t *testing.T) {
	parallel(t)

	client, _ := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 30)
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)

	// The factor is the application's, but a code proves nothing here, as
	// the PHP package's FreezeSkips::options() answers.
	for _, factor := range []string{"email-code", "text"} {
		assertErrorOn(t, b.PostJSON("/user/authenticators/"+factor+"/proof-options", map[string]any{"action": "remove", "target": app}),
			"proof", "Only a sign-in method you've had for a while, since before you signed in, can do this now.")
	}
	b.PostJSON("/user/authenticators/fax/proof-options", map[string]any{"action": "remove", "target": app}).AssertNotFound()
}

func TestAnEmailedCodeIsOnePerUserAndANewOneReplacesIt(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	old := addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	answer(b, "email-code", latestCode(t, fake, "taylor@example.test")).AssertOK()

	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}).AssertOK()

	if row := rowOf(t, client, id, "email-code"); row.ID == old {
		t.Fatal("the old one was kept")
	}
	methods := b.GetJSON("/methods").AssertOK().JSON[keyring.SignInMethods]()
	if len(methods.Authenticators) != 1 || methods.Authenticators[0].Hint == nil || *methods.Authenticators[0].Hint != "t•••@example.test" ||
		strings.Join(methods.Enrollable, ",") != "passkey,totp,email-code,text" || strings.Join(methods.PasswordToAdd, ",") != "passkey,totp,text" {
		t.Fatalf("%+v", methods)
	}
}

func TestAStepUpAsksForTheCodeOnTheConfirmPage(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	answer(b, "email-code", latestCode(t, fake, "taylor@example.test")).AssertOK()

	client.Travel(16 * time.Minute)
	b.DeleteJSON("/user/sessions", map[string]any{}).AssertStatus(423)
	b.GetJSON("/confirm").AssertJSONPath("props.factor", "password")
	// Not before the password.
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202)
	b.GetJSON("/confirm").AssertJSONPath("props.factor", "email-code").AssertJSONPath("props.challenge.sent", false)
	b.PostJSON("/confirm/email-code/send", map[string]any{}).AssertOK()
	b.PostJSON("/confirm/email-code", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}).AssertOK().
		AssertJSONPath("status", "authenticated")
	b.DeleteJSON("/user/sessions", map[string]any{}).AssertOK()
}

func TestSendingWithoutASignInOrForAFactorThatSendsNothingIsRefused(t *testing.T) {
	parallel(t)

	client, fake := coding(t, &texts{}, nil)
	id := createUser(t, client, "taylor@example.test")
	browser(client, "Nobody").PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertUnprocessable().AssertJSONPath("page", "login")

	addAppAgo(t, client, id, 30)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.PostJSON("/login/challenge/totp/send", map[string]any{}).AssertNotFound()
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertNotFound()
	b.PostJSON("/login/challenge/unknown/send", map[string]any{}).AssertNotFound()
	if sent := len(codesTo(fake, "taylor@example.test")); sent != 0 {
		t.Fatalf("%d codes were sent", sent)
	}
}

func TestWithEmailedCodesOffAUserWhoHasOneCantSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(managingAuthenticators))
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertUnprocessable().
		AssertJSONPath("errors.email.0", "Your account needs a sign-in method that isn't set up. Please contact support.")
	b := browser(client, "Browser 2")
	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertUnprocessable()
}

func TestAddingAStepForgetsTheBrowsersThatSignedInWithoutIt(t *testing.T) {
	parallel(t)

	// With devices, the known device; without, the proof a finished sign
	// in left in the browser.
	for _, devices := range []bool{true, false} {
		t.Run(strconv.FormatBool(devices), func(t *testing.T) {
			testAddingAStepForgetsTheBrowsers(t, func(cfg *keyring.Config) { cfg.Features.Devices = devices })
		})
	}
}

func testAddingAStepForgetsTheBrowsers(t *testing.T, devices func(cfg *keyring.Config)) {
	client, fake := coding(t, &texts{}, nil, devices)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	// A browser the owner signed in from, which would count as known.
	known := browser(client, "Known")
	signIn(known, "taylor@example.test", password).AssertOK()
	known.PostJSON("/logout", map[string]any{}).AssertNoContent()

	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}).AssertOK()
	rowOf(t, client, id, "email-code")

	for range 3 {
		stranger := browser(client, "Stranger")
		passwordStep(t, stranger, "taylor@example.test")
		stranger.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()
	}
	// Known no more: it counts with everyone else until it signs in again.
	passwordStep(t, known, "taylor@example.test")
	known.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertStatus(429)
}

func TestRegisterRefusesACodeFactorThatCantWork(t *testing.T) {
	parallel(t)

	for _, factor := range []keyring.CodeFactor[user]{
		{Key: "Text", DefaultName: "Text", Sender: &texts{}},
		{Key: "totp", DefaultName: "Text", Sender: &texts{}},
		{Key: "text", DefaultName: "Text", Sender: &texts{}, Length: 4},
		{Key: "text", DefaultName: "Text", Sender: &texts{}, ExpireAfter: time.Hour},
	} {
		err := registerError(t, quick().AddCodeFactor(factor))
		if err == nil {
			t.Errorf("%+v was taken", factor)
		}
	}
	if err := registerError(t, quick(func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = &keyring.EmailCodes{Length: 8, ExpireAfter: 20 * time.Minute, MaxGuesses: 5}
	})); err == nil || !strings.Contains(err.Error(), "[email-code]") {
		t.Errorf("emailed codes for twenty minutes were taken: %v", err)
	}
}
