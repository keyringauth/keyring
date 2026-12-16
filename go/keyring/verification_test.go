package keyring_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

// Email verification, and who may sign in while an address isn't verified.

// unverifiedUser adds a user with the test password whose address isn't
// verified, as one who just registered, and returns their ID.
func unverifiedUser(t testing.TB, client *laraveltest.Client, email string) int64 {
	t.Helper()

	hashed, err := hash.Make(client.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(client.Context(), db.Values{
		"name": "Ada", "email": email, "password": hashed, "created_at": now, "updated_at": now,
	})
	if err != nil {
		t.Fatal(err)
	}

	return id
}

// signedVerificationLink is the user's verification link, signed as the PHP
// package signs it: HMAC-SHA256, in hex, keyed with APP_KEY, over the path
// and its expires, relative to the site.
func signedVerificationLink(client *laraveltest.Client, id int64, email string, expires time.Time) string {
	sum := sha1.Sum([]byte(email))
	link := "/email/verify/" + strconv.FormatInt(id, 10) + "/" + hex.EncodeToString(sum[:]) + "?expires=" + strconv.FormatInt(expires.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(config.From(client.Context()).App.Key))
	mac.Write([]byte(link))

	return link + "&signature=" + hex.EncodeToString(mac.Sum(nil))
}

// mailedLink is the verification link the address was sent last.
func mailedLink(t testing.TB, client *laraveltest.Client, fake *mailtest.Fake, email string) string {
	t.Helper()

	sent := sentTo(fake, email)
	if len(sent) == 0 {
		t.Fatalf("%s was sent no email", email)
	}
	link := verificationLinkIn(sent[len(sent)-1], appURL(client))
	if link == "" {
		t.Fatalf("the email has no verification link: %q", sent[len(sent)-1].Text)
	}

	return link
}

// registered is an application where ada@example.test registered, and the
// link she was mailed.
func registered(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *mailtest.Fake, string) {
	t.Helper()

	client := newApp(t, registering(registrar{}, configure...))
	client.FreezeSecond()
	fake := mailtest.New(client)
	browser(client, "Browser 0").PostJSON("/register", registration("ada@example.test")).AssertOK()

	return client, fake, mailedLink(t, client, fake, "ada@example.test")
}

func TestFollowingTheLinkSignedOutThenSigningInFromThatBrowserVerifiesTheAddress(t *testing.T) {
	parallel(t)

	client, _, link := registered(t)
	verified := eventtest.New(client, eventtest.Only(keyring.Verified[user]{}))
	b := browser(client, "Browser 1")
	before := b.GetJSON("/login").Cookie(sessionCookie(client))

	opened := b.GetJSON(link).AssertUnauthorized().AssertExactJSON(map[string]any{
		"status":   "sign-in-to-verify",
		"message":  "Sign in to finish verifying your email address.",
		"page":     "login",
		"redirect": site("/login"),
	})
	if after := opened.Cookie(sessionCookie(client)); after == nil || before == nil || after.Value == before.Value {
		t.Error("following the link kept the session's ID")
	}
	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("opening the link verified the address")
	}

	signIn(b, "ada@example.test", newcomer).AssertOK().AssertJSONPath("status", "authenticated")

	if at := verifiedAt(t, client, "ada@example.test"); at == nil || *at != client.Now().UTC().Format(time.DateTime) {
		t.Errorf("the address was verified at %v, want now", at)
	}
	verified.AssertDispatchedTimes[keyring.Verified[user]](1)

	// Any browser may sign in now, and the link says it's done.
	signIn(browser(client, "Browser 2"), "ada@example.test", newcomer).AssertOK()
	b.GetJSON(link).AssertOK().AssertExactJSON(map[string]any{
		"status": "email-verified", "message": "Your email address is verified.", "justNow": false, "redirect": site("/dashboard"),
	})
}

func TestABrowserVisitingTheLinkIsSentToSignInAndBack(t *testing.T) {
	parallel(t)

	client, _, link := registered(t)
	b := client.NewBrowser()

	b.WithHeader("Accept", "text/html").WithoutRedirects().Get(link).AssertRedirect(site("/login"))
	b.GetJSON("/login").AssertJSONPath("props.status", "Sign in to finish verifying your email address.")

	// Signed in, it comes back to the link.
	signIn(b.WithHeader("Accept", "application/json"), "ada@example.test", newcomer).AssertOK().AssertJSONPath("redirect", site(link))
}

func TestAnotherBrowsersFollowedLinkDoesntLetThisOneSignIn(t *testing.T) {
	parallel(t)

	client, _, link := registered(t)

	browser(client, "Browser 1").GetJSON(link).AssertUnauthorized()

	signIn(browser(client, "Browser 2"), "ada@example.test", newcomer).AssertUnprocessable()
	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("the address was verified")
	}
}

func TestAFollowedLinkLetsTheBrowserSignInOnlyWhileItsGood(t *testing.T) {
	parallel(t)

	client, _, link := registered(t, func(cfg *keyring.Config) { cfg.VerificationLinkFor = 5 * time.Minute })
	b := browser(client, "Browser 1")
	b.GetJSON(link).AssertUnauthorized()

	client.Travel(6 * time.Minute)

	signIn(b, "ada@example.test", newcomer).AssertUnprocessable()
}

func TestAFollowedLinkLetsOnlyItsOwnAccountSignIn(t *testing.T) {
	parallel(t)

	client, fake, link := registered(t)
	browser(client, "Browser 0").PostJSON("/register", registration("grace@example.test")).AssertOK()
	mailedLink(t, client, fake, "grace@example.test")
	b := browser(client, "Browser 1")
	b.GetJSON(link).AssertUnauthorized()

	signIn(b, "grace@example.test", newcomer).AssertUnprocessable()
}

func TestAFollowedLinkLetsAPasskeyAloneSignInAndAnUnfollowedOneDoesnt(t *testing.T) {
	parallel(t)

	client, _, link := registered(t)
	id := userID(t, client, "ada@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)

	stranger := browser(client, "Browser 1")
	refusedPasskey(t, signInWithPasskey(stranger, key.assert(t, loginOptions(t, stranger))))

	b := browser(client, "Browser 2")
	b.GetJSON(link).AssertUnauthorized()
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
	if verifiedAt(t, client, "ada@example.test") == nil {
		t.Error("signing in with a passkey from the browser that followed the link didn't verify the address")
	}
}

func TestASignInWaitingForItsSecondFactorEndsWhenTheFollowedLinkRunsOut(t *testing.T) {
	parallel(t)

	client, _, link := registered(t, func(cfg *keyring.Config) { cfg.VerificationLinkFor = 2 * time.Minute })
	addApp(t, client, userID(t, client, "ada@example.test"), appSecret, "sha1")
	b := browser(client, "Browser 1")
	b.GetJSON(link).AssertUnauthorized()
	signIn(b, "ada@example.test", newcomer).AssertStatus(http.StatusAccepted)

	client.Travel(3 * time.Minute)

	if res := answer(b, "totp", code(client, 0)); res.Status == http.StatusOK {
		t.Error("the sign in carried on once the link it followed ran out")
	}
	if signedIn(t, b) || verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("the browser was signed in")
	}
}

func TestALinkThePHPPackageSignedOpensAndOneTamperedWithOrRunOutIsRefused(t *testing.T) {
	parallel(t)

	client, _, _ := registered(t)
	id := userID(t, client, "ada@example.test")
	b := browser(client, "Browser 1")

	b.GetJSON(signedVerificationLink(client, id, "ada@example.test", client.Now().Add(time.Hour))).AssertUnauthorized().
		AssertJSONPath("status", "sign-in-to-verify")

	link := signedVerificationLink(client, id, "ada@example.test", client.Now().Add(time.Hour))
	browser(client, "Browser 2").GetJSON(link[:len(link)-64]+strings.Repeat("0", 64)).AssertForbidden().
		AssertJSONPath("message", "Invalid signature.")

	client.Travel(61 * time.Minute)
	browser(client, "Browser 3").GetJSON(link).AssertForbidden()

	refusals := 0
	for _, row := range events(t, client) {
		if row.Type == "link_refused" {
			refusals++
		}
	}
	if refusals != 2 {
		t.Errorf("%d refused links were logged, want 2", refusals)
	}
}

func TestOpenedSignedOutWhereRegistrationRevealsTakenAddressesItsTheSignInPage(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	id := unverifiedUser(t, client, "ada@example.test")

	browser(client, "Browser 1").GetJSON(signedVerificationLink(client, id, "ada@example.test", client.Now().Add(time.Hour))).
		AssertUnauthorized().AssertJSONPath("message", "Unauthenticated.")
}

func TestTheLinksPageForItsOwnerPostsItsSignatureBackAndThatVerifies(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	client.FreezeSecond()
	verified := eventtest.New(client, eventtest.Only(keyring.Verified[user]{}))
	id := unverifiedUser(t, client, "ada@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "ada@example.test", password).AssertOK()
	link := signedVerificationLink(client, id, "ada@example.test", client.Now().Add(time.Hour))
	path, expires, signature := parts(t, link)

	b.GetJSON(link).AssertOK().AssertExactJSON(map[string]any{
		"page": "email-verification",
		"props": map[string]any{
			"email": "ada@example.test", "url": path, "expires": expires, "signature": signature,
		},
	})
	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("opening the page verified the address")
	}

	press(b, path, expires, signature).AssertOK().AssertExactJSON(map[string]any{
		"status": "email-verified", "message": "Your email address is verified.", "justNow": true, "redirect": site("/dashboard?verified=1"),
	})
	if verifiedAt(t, client, "ada@example.test") == nil {
		t.Error("the button didn't verify the address")
	}
	verified.AssertDispatchedTimes[keyring.Verified[user]](1)

	// Pressed again it says so, verifying nothing more.
	press(b, path, expires, signature).AssertOK().AssertJSONPath("justNow", true)
	verified.AssertDispatchedTimes[keyring.Verified[user]](1)
}

func TestTheButtonTakesItsSignatureFromTheBodyAlone(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	id := unverifiedUser(t, client, "ada@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "ada@example.test", password).AssertOK()
	link := signedVerificationLink(client, id, "ada@example.test", client.Now().Add(time.Hour))
	path, expires, _ := parts(t, link)

	press(b, path, expires, strings.Repeat("0", 64)).AssertForbidden()
	b.PostJSON(link, map[string]any{}).AssertForbidden()

	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("the address was verified")
	}
}

func TestAnotherUsersLinkIsRefusedAndPutOnRecord(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	id := unverifiedUser(t, client, "ada@example.test")
	someone := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	link := signedVerificationLink(client, id, "ada@example.test", client.Now().Add(time.Hour))
	path, expires, signature := parts(t, link)

	b.GetJSON(link).AssertForbidden().AssertJSONPath("message", "This action is unauthorized.")
	press(b, path, expires, signature).AssertForbidden()

	refused := 0
	for _, row := range events(t, client) {
		if row.Type == "access_refused" && row.AuthenticatableID != nil && *row.AuthenticatableID == someone &&
			sameJSON(client.Context(), text(row.Meta), `{"resource":"email_verification","id":"`+strconv.FormatInt(id, 10)+`"}`) {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("%d refusals were logged for the other user, want 2", refused)
	}
	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("the address was verified")
	}
}

func TestTheNoticePageAndAskingForAnotherLink(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	fake := mailtest.New(client)
	unverifiedUser(t, client, "ada@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "ada@example.test", password).AssertOK()

	b.GetJSON("/email/verify").AssertOK().AssertExactJSON(map[string]any{"page": "verify-email", "props": map[string]any{"status": nil}})
	b.PostJSON("/email/verification-notification", map[string]any{}).AssertOK().AssertExactJSON(map[string]any{
		"status": "verification-link-sent", "message": "We've emailed you a new verification link.",
	})
	mailedLink(t, client, fake, "ada@example.test")

	createUser(t, client, "taylor@example.test")
	verifiedBrowser := signedInBrowser(t, client, "Browser 2")
	verifiedBrowser.GetJSON("/email/verify").AssertOK().AssertJSONPath("status", "email-verified").AssertJSONPath("justNow", false)
	verifiedBrowser.PostJSON("/email/verification-notification", map[string]any{}).AssertOK().AssertJSONPath("status", "email-verified")
	if got := len(sentTo(fake, "taylor@example.test")); got != 0 {
		t.Errorf("a verified user was sent %d emails", got)
	}
}

func TestAnotherLinkIsMailedNoMoreOftenThanRegisteringWouldMailIt(t *testing.T) {
	parallel(t)

	client, fake, _ := registered(t, revealing, func(cfg *keyring.Config) { cfg.Limits.Notices = 2 })
	b := browser(client, "Browser 1")
	signIn(b, "ada@example.test", newcomer).AssertOK()

	b.PostJSON("/email/verification-notification", map[string]any{}).AssertOK()
	b.PostJSON("/email/verification-notification", map[string]any{}).AssertStatus(http.StatusTooManyRequests).
		AssertJSONPath("errors.email.0", "Too many login attempts. Please try again in 3600 seconds.")

	if got := len(sentTo(fake, "ada@example.test")); got != 2 {
		t.Errorf("%d links were mailed, want 2", got)
	}
}

func TestPressingTheButtonsIsLimitedForTheSignedInUser(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	for range 6 {
		b.PostJSON("/email/verification-notification", map[string]any{}).AssertOK()
	}
	b.PostJSON("/email/verification-notification", map[string]any{}).AssertStatus(http.StatusTooManyRequests).
		AssertExactJSON(map[string]any{"message": "Too Many Attempts.", "reason": "throttled"})

	found := false
	for _, row := range events(t, client) {
		found = found || row.Type == "rate_limited" && row.Severity == "warning" &&
			strings.Contains(text(row.Meta), `"limiter":"keyring"`) && strings.Contains(text(row.Meta), `"route":"verification.send"`)
	}
	if !found {
		t.Error("the refusal wasn't logged as rate_limited")
	}
}

func TestVerificationIsOnlyThereOnceItsTurnedOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.GetJSON("/email/verify").AssertNotFound()
	b.PostJSON("/email/verification-notification", map[string]any{}).AssertNotFound()
}

func TestAnUnverifiedAddressIsSentNoNoticeAndEarnsNoTrust(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing, withDevices))
	client.FreezeSecond()
	fake := mailtest.New(client)
	id := unverifiedUser(t, client, "ada@example.test")
	addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Browser 1")

	b.PostJSON("/login", map[string]any{"email": "ada@example.test", "password": password, "trust": true}).AssertStatus(http.StatusAccepted)
	answer(b, "totp", code(client, 0)).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until != nil {
		t.Errorf("the device of an unverified address is trusted until %v", until)
	}
	if got := len(queuedTo(fake, "ada@example.test")); got != 0 {
		t.Errorf("the unverified address was sent %d notices", got)
	}

	// Verified, the next browser earns both.
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email_verified_at": client.Now().UTC().Truncate(time.Second)}); err != nil {
		t.Fatal(err)
	}
	other := browser(client, "Browser 2")
	other.PostJSON("/login", map[string]any{"email": "ada@example.test", "password": password, "trust": true}).AssertStatus(http.StatusAccepted)
	answer(other, "totp", code(client, 1)).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 2")]; until == nil {
		t.Error("the device of a verified address isn't trusted")
	}
	if got := len(queuedTo(fake, "ada@example.test")); got != 1 {
		t.Errorf("the verified address was sent %d notices, want the new device's", got)
	}
}

// userID is the ID of the user with the address.
func userID(t testing.TB, client *laraveltest.Client, email string) int64 {
	t.Helper()

	type row struct {
		ID int64 `db:"id"`
	}
	found, err := db.SelectOne[row](client.Context(), "select id from users where email = ?", email)
	if err != nil {
		t.Fatal(err)
	}

	return found.ID
}

// usersThatCantVerify find users as auth.ModelUsers does, but have no way
// to record a verified address.
type usersThatCantVerify struct {
	models auth.ModelUsers[user]
}

func (u usersThatCantVerify) Find(ctx context.Context, id string) (*user, error) {
	return u.models.Find(ctx, id)
}

func (u usersThatCantVerify) FindForLogin(ctx context.Context, login string) (*user, error) {
	return u.models.FindForLogin(ctx, login)
}

func (u usersThatCantVerify) FindByEmail(ctx context.Context, email string) (*user, error) {
	return u.models.FindByEmail(ctx, email)
}

func (u usersThatCantVerify) UpdatePassword(ctx context.Context, found *user, hash string) error {
	return u.models.UpdatePassword(ctx, found, hash)
}

func (u usersThatCantVerify) UpdateRememberToken(ctx context.Context, found *user, token string) error {
	return u.models.UpdateRememberToken(ctx, found, token)
}

func TestVerificationNeedsUsersThatCanRecordIt(t *testing.T) {
	parallel(t)

	err := registerError(t, keyring.New[user](func(cfg *keyring.Config) { cfg.Features.EmailVerification = true }).FindUsersWith(usersThatCantVerify{}))
	if err == nil || !strings.Contains(err.Error(), "has no MarkEmailAsVerified method") {
		t.Errorf("Register answered %v", err)
	}
}

func TestWithoutVerificationAnUnverifiedAddressIsSentNoticesAndEarnsTrust(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	fake := mailtest.New(client)
	id := unverifiedUser(t, client, "ada@example.test")
	addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Browser 1")

	b.PostJSON("/login", map[string]any{"email": "ada@example.test", "password": password, "trust": true}).AssertStatus(http.StatusAccepted)
	answer(b, "totp", code(client, 0)).AssertOK()

	if trustedUntil(t, client)[deviceOn(t, client, "Browser 1")] == nil {
		t.Error("the device isn't trusted")
	}
	if got := len(queuedTo(fake, "ada@example.test")); got != 1 {
		t.Errorf("%d notices were sent, want the new device's", got)
	}
}

func TestTheApplicationsOwnEmailsAreSentInKeyringsPlace(t *testing.T) {
	parallel(t)

	var given []keyring.AccountEmail
	client := newApp(t, registering(registrar{}, func(cfg *keyring.Config) {
		cfg.Notifications.AccountMail = func(_ context.Context, email keyring.AccountEmail) mail.Mailable {
			given = append(given, email)

			return mail.Message{Subject: "Our own " + email.Type, Text: email.URL}
		}
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK()
	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()

	if len(given) != 2 || given[0].Type != "verify_email" || given[0].Minutes != 60 || !linkShape.MatchString(strings.TrimPrefix(given[0].URL, appURL(client))) ||
		given[1].Type != "already_registered" || given[1].URL != appURL(client)+"/login" || given[1].ResetURL != "" {
		t.Errorf("the application was given %+v", given)
	}
	if sent := sentTo(fake, "ada@example.test"); len(sent) != 1 || sent[0].Subject != "Our own verify_email" {
		t.Errorf("ada was sent %v", sent)
	}
	if sent := sentTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].Subject != "Our own already_registered" {
		t.Errorf("taylor was sent %v", sent)
	}
}

// changeAddress gives the user with the address another.
func changeAddress(t testing.TB, client *laraveltest.Client, from, to string) {
	t.Helper()

	if _, err := db.Table("users").Where("email", "=", from).Update(client.Context(), db.Values{"email": to}); err != nil {
		t.Fatal(err)
	}
}

func TestALinkFollowedBeforeTheAddressChangedDoesntLetTheBrowserSignIn(t *testing.T) {
	parallel(t)

	client, _, link := registered(t)
	b := browser(client, "Browser 1")
	b.GetJSON(link).AssertUnauthorized()

	changeAddress(t, client, "ada@example.test", "ada.new@example.test")

	signIn(b, "ada.new@example.test", newcomer).AssertUnprocessable()
	if verifiedAt(t, client, "ada.new@example.test") != nil {
		t.Error("the new address was verified with the old one's link")
	}
}

func TestALinkForTheAddressTheAccountHadIsRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	id := unverifiedUser(t, client, "ada@example.test")
	link := signedVerificationLink(client, id, "ada@example.test", client.Now().Add(time.Hour))
	path, expires, signature := parts(t, link)
	changeAddress(t, client, "ada@example.test", "ada.new@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "ada.new@example.test", password).AssertOK()

	b.GetJSON(link).AssertForbidden()
	press(b, path, expires, signature).AssertForbidden()

	if verifiedAt(t, client, "ada.new@example.test") != nil {
		t.Error("the new address was verified with the old one's link")
	}
}

// usersThatFailToVerify fail to record a verified address while failures
// is above zero.
type usersThatFailToVerify struct {
	auth.ModelUsers[user]
	failures *atomic.Int32
}

func (u usersThatFailToVerify) MarkEmailAsVerified(ctx context.Context, found *user) error {
	if u.failures.Add(-1) >= 0 {
		return errors.New("the users table is read only just now")
	}

	return u.ModelUsers.MarkEmailAsVerified(ctx, found)
}

func TestAFollowedLinkIsKeptWhenVerifyingOnSignInFails(t *testing.T) {
	parallel(t)

	failures := &atomic.Int32{}
	client := newApp(t, registering(registrar{}).FindUsersWith(usersThatFailToVerify{failures: failures}))
	fake := mailtest.New(client)
	browser(client, "Browser 0").PostJSON("/register", registration("ada@example.test")).AssertOK()
	link := mailedLink(t, client, fake, "ada@example.test")
	b := browser(client, "Browser 1")
	b.GetJSON(link).AssertUnauthorized()

	failures.Store(1)

	// The browser keeps the link, for whatever verifying it next.
	signIn(b, "ada@example.test", newcomer).AssertInternalServerError().AssertSessionPresent("keyring.verifying")
	if verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("the address was verified")
	}
}

func TestAnotherLinkCountsDownHoweverLongTheLimitHasLeft(t *testing.T) {
	parallel(t)

	client, _, _ := registered(t, revealing, func(cfg *keyring.Config) {
		cfg.Limits.Notices = 1
		cfg.Limits.LongestLock = time.Minute
	})
	b := browser(client, "Browser 1")
	signIn(b, "ada@example.test", newcomer).AssertOK()

	b.PostJSON("/email/verification-notification", map[string]any{}).AssertStatus(http.StatusTooManyRequests).
		AssertJSONPath("errors.email.0", "Too many login attempts. Please try again in 3600 seconds.")
}
