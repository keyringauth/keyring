package keyring_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

const firefox = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"

// queuedTo are the emails queued for an address, oldest first.
func queuedTo(fake *mailtest.Fake, address string) []*mail.Email {
	var found []*mail.Email
	for _, queued := range fake.QueuedEmails() {
		for _, to := range queued.Email.To {
			if to.Email == address {
				found = append(found, queued.Email)
			}
		}
	}

	return found
}

// sentTo are the emails sent for an address with the mailer, not queued,
// oldest first: the account emails (AccountEmail).
func sentTo(fake *mailtest.Fake, address string) []*mail.Email {
	var found []*mail.Email
	for _, sent := range fake.Emails() {
		if sent.HasTo(address) {
			found = append(found, sent)
		}
	}

	return found
}

// appURL is the application's APP_URL, where emailed links start.
func appURL(client *laraveltest.Client) string {
	return strings.TrimRight(config.From(client.Context()).App.URL, "/")
}

func TestASignInFromANewDeviceEmailsTheUserTheThisWasntMeLink(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("%d emails were queued for the user, want the new device's", len(sent))
	}
	email := sent[0]
	device := deviceOn(t, client, firefox)
	now := client.Now().UTC()
	link := appURL(client) + "/devices/" + device + "/report?expires=" + strconv.FormatInt(now.Add(7*24*time.Hour).Unix(), 10) + "&signature="
	when := "When: " + now.Format("Mon, Jan 2, 2006 3:04 PM")

	if email.Subject != "New sign-in to your account" {
		t.Errorf("the subject is %q", email.Subject)
	}
	text := regexp.MustCompile(`^` + regexp.QuoteMeta("Your account was just signed in to from a device we haven't seen before.\n\n"+when+
		"\n\nDevice: Firefox on Windows\n\nIP address: 192.0.2.1\n\nThis wasn't me: "+link) + `[0-9a-f]{64}` +
		regexp.QuoteMeta("\n\nIf this wasn't you, change your password and check your sign-in methods straight away.") + `$`)
	if !text.MatchString(email.Text) {
		t.Errorf("the text is %q", email.Text)
	}
	htmlBody := regexp.MustCompile(`^` + regexp.QuoteMeta("<p>Your account was just signed in to from a device we haven&#39;t seen before.</p>\n<p>"+when+
		"</p>\n<p>Device: Firefox on Windows</p>\n<p>IP address: 192.0.2.1</p>\n<p><a href=\""+strings.ReplaceAll(link, "&", "&amp;")) + `[0-9a-f]{64}` +
		regexp.QuoteMeta("\">This wasn&#39;t me</a></p>\n<p>If this wasn&#39;t you, change your password and check your sign-in methods straight away.</p>") + `$`)
	if !htmlBody.MatchString(email.HTML) {
		t.Errorf("the HTML is %q", email.HTML)
	}

	// Signing in on the same browser again is no new device.
	b := browser(client, firefox)
	signIn(b, "taylor@example.test", password).AssertOK()
	if got := len(queuedTo(fake, "taylor@example.test")); got != 2 {
		t.Fatalf("%d emails, want one for each browser new to the account", got)
	}
}

func TestABrowserTheAccountHasUsedGetsNoEmail(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	signIn(b, "taylor@example.test", password).AssertOK()

	if got := len(queuedTo(fake, "taylor@example.test")); got != 1 {
		t.Errorf("%d emails were queued, want only the first sign in's", got)
	}
}

func TestWithDevicesOffNoNewDeviceEmailIsSent(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, "Browser 1")

	fake.AssertNothingSent()
}

func TestNoticesOfOneTypeAreCappedForEachAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Limits.Notices = 2
		cfg.Limits.NoticesPer = time.Hour
	}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")

	for i := range 3 {
		signedInBrowser(t, client, "Browser "+strconv.Itoa(i))
	}
	signIn(browser(client, "Browser 9"), "other@example.test", password).AssertOK()

	if got := len(queuedTo(fake, "taylor@example.test")); got != 2 {
		t.Errorf("%d emails were queued, want the cap's 2", got)
	}
	if got := len(queuedTo(fake, "other@example.test")); got != 1 {
		t.Errorf("another account was sent %d emails, want its own", got)
	}
	// Every sign in is on the security log all the same.
	if got := len(loggedOf(t, client, "new_device")); got != 4 {
		t.Errorf("%d new devices were logged, want every one", got)
	}
	// Counted under the PHP package's key, so the two share the count.
	sum := sha1.Sum([]byte(`new_device|App\Models\User:` + strconv.FormatInt(id, 10)))
	if count, ok, err := cache.Get[int64](client.Context(), "keyring-notice:"+hex.EncodeToString(sum[:])); err != nil || !ok || count != 2 {
		t.Errorf("the count is %d (%v, %v), want 2 under the PHP package's key", count, ok, err)
	}

	client.Travel(time.Hour + time.Second)
	signedInBrowser(t, client, "Browser 4")

	if got := len(queuedTo(fake, "taylor@example.test")); got != 3 {
		t.Errorf("%d emails were queued, want another once the hour was up", got)
	}
}

func TestWithNoNoticeLimitEveryNewDeviceIsEmailed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Limits.Notices = 0
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	for i := range 7 {
		signedInBrowser(t, client, "Browser "+strconv.Itoa(i))
	}

	if got := len(queuedTo(fake, "taylor@example.test")); got != 7 {
		t.Errorf("%d emails were queued, want one for each of the 7", got)
	}
}

func TestANoticeTurnedOffIsntSentButStillLogged(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Notifications.Off = []string{"new_device"}
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, "Browser 1")

	fake.AssertNothingSent()
	if got := len(loggedOf(t, client, "new_device")); got != 1 {
		t.Errorf("%d new devices were logged, want 1", got)
	}
}

func TestTheApplicationCanWriteTheEmailItself(t *testing.T) {
	parallel(t)

	var given keyring.SecurityNotice
	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.SupportContact = "help@example.test"
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return mail.Message{Subject: "Was this you?", Text: "Our own words: " + notice.URL}
		}
	}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 || sent[0].Subject != "Was this you?" || !strings.HasPrefix(sent[0].Text, "Our own words: "+appURL(client)+"/devices/") {
		t.Fatalf("the application's email wasn't the one queued: %v", sent)
	}
	if given.Type != "new_device" || given.Device != "Firefox on Windows" || given.IP != "192.0.2.1" || given.Contact != "help@example.test" ||
		!given.At.Equal(client.Now()) || given.Action() != "This wasn't me" {
		t.Errorf("the application was given %+v", given)
	}
}

func TestAnEmailThatCantBeMadeNeverFailsTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(context.Context, keyring.SecurityNotice) mail.Mailable {
			panic("no template")
		}
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	b := signedInBrowser(t, client, "Browser 1")

	if !signedIn(t, b) {
		t.Error("the sign in failed with its email")
	}
	fake.AssertNothingSent()
	client.AssertReported(keyring.ErrNoticeMailForTest)
}

func TestTheSupportContactEndsTheEmail(t *testing.T) {
	parallel(t)

	for _, c := range []struct{ contact, text, html string }{
		{"help@example.test", "If this wasn't you and you need help, contact us: help@example.test",
			`<p>If this wasn&#39;t you and you need help, contact us: <a href="mailto:help@example.test">help@example.test</a></p>`},
		{"https://example.test/help?a=1&b=2", "If this wasn't you and you need help, contact us: https://example.test/help?a=1&b=2",
			`<p>If this wasn&#39;t you and you need help, contact us: <a href="https://example.test/help?a=1&amp;b=2">https://example.test/help?a=1&amp;b=2</a></p>`},
		{"0800 <123>", "If this wasn't you and you need help, contact us: 0800 <123>",
			`<p>If this wasn&#39;t you and you need help, contact us: 0800 &lt;123&gt;</p>`},
	} {
		message := keyring.SecurityNotice{Type: "new_device", When: "Mon, Nov 30, 2026 3:04 PM", Contact: c.contact}.Build(t.Context())

		if !strings.HasSuffix(message.Text, "straight away.\n\n"+c.text) || !strings.HasSuffix(message.HTML, "straight away.</p>\n"+c.html) {
			t.Errorf("with %q the email ends\n%q\n%q", c.contact, message.Text, message.HTML)
		}
	}

	// Without a contact, a button or the device, those lines are left out.
	message := keyring.SecurityNotice{Type: "new_device", When: "Mon, Nov 30, 2026 3:04 PM"}.Build(t.Context())
	if message.Text != "Your account was just signed in to from a device we haven't seen before.\n\nWhen: Mon, Nov 30, 2026 3:04 PM\n\n"+
		"If this wasn't you, change your password and check your sign-in methods straight away." {
		t.Errorf("the email is %q", message.Text)
	}
}

func TestEmailedLinksStartAtTheLinkRootNeverTheRequestsHost(t *testing.T) {
	parallel(t)

	// Each on an application of its own, one after the other, as two
	// RefreshDatabase transactions on one PostgreSQL database would wait
	// for each other.
	t.Run("the link root", func(t *testing.T) {
		client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
			cfg.LinkRoot = func(context.Context) string { return "https://app.example.test/" }
		}))
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		signIn(browser(client, "Browser 1").WithHeader("Host", "evil.example"), "taylor@example.test", password).AssertOK()

		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 || !strings.Contains(sent[0].Text, "This wasn't me: https://app.example.test/devices/") || strings.Contains(sent[0].Text, "evil.example") {
			t.Fatalf("the email is %v", sent)
		}
	})

	// Without one, APP_URL, whatever the Host header said.
	t.Run("APP_URL", func(t *testing.T) {
		client := newApp(t, quick(withDevices))
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		signIn(browser(client, "Browser 1").WithHeader("Host", "evil.example"), "taylor@example.test", password).AssertOK()

		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 || !strings.Contains(sent[0].Text, "This wasn't me: "+appURL(client)+"/devices/") || strings.Contains(sent[0].Text, "evil.example") {
			t.Fatalf("the email is %v", sent)
		}
	})
}

func TestALinkUnderAPrefixIsSignedWhereTheRouteIs(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Prefix = "/account"
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	b.PostJSON("/account/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertOK()

	link := linkIn(t, queuedTo(fake, "taylor@example.test"))

	if !strings.HasPrefix(link, "/account/devices/"+deviceOn(t, client, "Browser 1")+"/report?") {
		t.Fatalf("the link is %s", link)
	}
	browser(client, "Phone").GetJSON(link).AssertOK()
}

// panickingMail is an email whose Build panics, as one of the
// application's with a template that breaks would.
type panickingMail struct{}

func (panickingMail) Build(context.Context) mail.Message {
	panic("the template broke")
}

func TestAnEmailThatPanicsAsItsBuiltNeverFailsTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(context.Context, keyring.SecurityNotice) mail.Mailable {
			return panickingMail{}
		}
	}))
	mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	b := signedInBrowser(t, client, "Browser 1")

	if !signedIn(t, b) {
		t.Error("the sign in failed with its email")
	}
	client.AssertReported(keyring.ErrNoticePanickedForTest)
}

func TestALinkRootThatPanicsSendsTheNoticeWithoutTheLink(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.LinkRoot = func(context.Context) string { panic("no root") }
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	b := signedInBrowser(t, client, "Browser 1")

	if !signedIn(t, b) {
		t.Error("the sign in failed with its link")
	}
	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 || strings.Contains(sent[0].Text, "This wasn't me") {
		t.Errorf("the emails are %v, want the notice without its link", sent)
	}
	client.AssertReported(keyring.ErrNoticePanickedForTest)
}

func TestABrowserResumedOnNoDeviceIsEmailedWithoutTheLink(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Devices.Limit = 1
	}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	delete(held.cookies, "known_device")

	// At the limit, "remember me" brings the session back on no device:
	// there's nothing for the link to sign out.
	lostSession(t, client, held, firefox).GetJSON("/user/sessions").AssertOK()

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 2 {
		t.Fatalf("%d emails were queued for the user, want the sign in's and the resume's", len(sent))
	}
	email := sent[1]
	when := "When: " + client.Now().UTC().Format("Mon, Jan 2, 2006 3:04 PM")
	if email.Subject != "New sign-in to your account" {
		t.Errorf("the subject is %q", email.Subject)
	}
	if want := "Your account was just signed in to from a device we haven't seen before.\n\n" + when +
		"\n\nDevice: Firefox on Windows\n\nIP address: 192.0.2.1\n\nIf this wasn't you, change your password and check your sign-in methods straight away."; email.Text != want {
		t.Errorf("the text is %q, want %q", email.Text, want)
	}
	if strings.Contains(email.HTML, "<a ") {
		t.Errorf("the HTML has a link: %q", email.HTML)
	}
}

func TestAUserWithNoAddressIsSentNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	delete(held.cookies, "known_device")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email": ""}); err != nil {
		t.Fatal(err)
	}

	// A new device, with the address gone since the sign in.
	lostSession(t, client, held, "Browser 2").GetJSON("/user/sessions").AssertOK()

	if queued := fake.QueuedEmails(); len(queued) != 1 {
		t.Errorf("%d emails were queued, want only the sign in's, before the address went", len(queued))
	}
	if logged := loggedOf(t, client, "new_device"); len(logged) != 2 {
		t.Errorf("%d new devices were logged, want both", len(logged))
	}
	client.AssertNothingReported()
}

func TestWhateverAUserNamedAKeyIsEscapedInTheHTML(t *testing.T) {
	parallel(t)

	email := keyring.SecurityNotice{Type: "authenticator_added", When: "Monday", Name: `<a href="https://evil.test">key</a>`}.Build(t.Context())

	if !strings.Contains(email.HTML, "<p>&#34;&lt;a href=&#34;https://evil.test&#34;&gt;key&lt;/a&gt;&#34; was added") || strings.Contains(email.HTML, `<a href="https://evil.test">`) {
		t.Errorf("the HTML is %q", email.HTML)
	}
	// The plain text shows it as it was named.
	if !strings.HasPrefix(email.Text, `"<a href="https://evil.test">key</a>" was added`) {
		t.Errorf("the text is %q", email.Text)
	}
}

func TestARemovedPasswordSaysHowTheUserSignsInNowAndAsksForNoPassword(t *testing.T) {
	parallel(t)

	notice := keyring.SecurityNotice{Type: "password_removed", When: "Thu, Dec 3, 2026 7:41 PM", At: time.Now()}

	if got := notice.Intro(); got != "The password for your account was just removed. You now sign in another way, such as with a passkey." {
		t.Errorf("the intro is %q", got)
	}
	if got := notice.IfNotYou(); got != "If this wasn't you, someone else may be signed in to your account. Sign out of your account everywhere and remove any sign-in method you don't recognise straight away." {
		t.Errorf("the last word is %q", got)
	}
	if text := notice.Build(t.Context()).Text; strings.Contains(text, "change your password") {
		t.Errorf("the email asks for a password: %q", text)
	}
}
