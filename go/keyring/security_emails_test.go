package keyring_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/console"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// emailsWithSubject returns the emails queued for address whose subject
// matches subject, oldest first.
func emailsWithSubject(fake *mailtest.Fake, address, subject string) []*mail.Email {
	var found []*mail.Email
	for _, email := range queuedTo(fake, address) {
		if email.Subject == subject {
			found = append(found, email)
		}
	}

	return found
}

// --- second_factor_failed ---

func TestAFailedSecondFactorAfterThePasswordEmailsTheUser(t *testing.T) {
	parallel(t)

	k := quick(locatedAt(fakeAt(t, keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}})), func(cfg *keyring.Config) {
		cfg.SupportContact = "help@example.test"
	}).GreetUsing(byFirstName).TimezoneUsing(func(context.Context, *user) string { return "America/New_York" })
	client := newApp(t, k)
	client.TravelTo(theMoment).FreezeSecond()
	fake := mailtest.New(client)
	userWithApp(t, client, "taylor@example.test")

	b := browser(client, firefox)
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", "000000").AssertUnprocessable()

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("%d emails were queued, want second_factor_failed", len(sent))
	}
	email := sent[0]
	if email.Subject != "Someone entered your password" {
		t.Errorf("the subject is %q", email.Subject)
	}
	wantText := "Hello Taylor,\n\n" +
		"Someone signed in with your password but couldn't complete the second step. If this wasn't you, your password is probably known to someone else.\n\n" +
		"When: Thu, Dec 3, 2026 2:41 PM\n\n" +
		"Device: Firefox on Windows\n\n" +
		"Location: near Leeds, United Kingdom\n\n" +
		"IP address: 192.0.2.1\n\n" +
		"If this wasn't you, change your password and check your sign-in methods straight away.\n\n" +
		"If this wasn't you and you need help, contact us: help@example.test"
	if email.Text != wantText {
		t.Errorf("the text is\n%q\nwant\n%q", email.Text, wantText)
	}
	wantHTML := "<p>Hello Taylor,</p>\n" +
		"<p>Someone signed in with your password but couldn&#39;t complete the second step. If this wasn&#39;t you, your password is probably known to someone else.</p>\n" +
		"<p>When: Thu, Dec 3, 2026 2:41 PM</p>\n" +
		"<p>Device: Firefox on Windows</p>\n" +
		"<p>Location: near Leeds, United Kingdom</p>\n" +
		"<p>IP address: 192.0.2.1</p>\n" +
		"<p>If this wasn&#39;t you, change your password and check your sign-in methods straight away.</p>\n" +
		`<p>If this wasn&#39;t you and you need help, contact us: <a href="mailto:help@example.test">help@example.test</a></p>`
	if email.HTML != wantHTML {
		t.Errorf("the HTML is\n%q\nwant\n%q", email.HTML, wantHTML)
	}
}

func TestAFailedSecondFactorAfterSSONamesTheLinkAndSaysNothingOfAPassword(t *testing.T) {
	parallel(t)

	var given keyring.SecurityNotice
	client := newApp(t, quick(ssoOn, func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return notice
		}
	}))
	p := newIdP(t, client)
	id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1", email: "taylor@idp.test"})
	addApp(t, client, id, appSecret, "sha1")
	fake := mailtest.New(client)

	b := browser(client, firefox)
	authorize := startSSO(t, b, "")
	b.GetJSON(p.signIn(authorize, account{subject: "sub-1", email: "taylor@idp.test"})).AssertStatus(202)
	answer(b, "totp", "000000").AssertUnprocessable()

	sent := emailsWithSubject(fake, "taylor@example.test", "Someone started signing in to your account")
	if len(sent) != 1 {
		t.Fatalf("the emails queued were %v, want second_factor_failed for SSO", queuedTo(fake, "taylor@example.test"))
	}
	if given.Type != "second_factor_failed" || given.Name != "IdP (taylor@idp.test)" {
		t.Errorf("the notice was %+v", given)
	}
	wantIntro := "Someone signed in with IdP (taylor@idp.test) but couldn't complete the second step. If this wasn't you, someone else can probably sign in to that account."
	if !strings.HasPrefix(sent[0].Text, wantIntro) {
		t.Errorf("the text is %q", sent[0].Text)
	}
	if strings.Contains(given.Intro(), "password") {
		t.Errorf("the intro mentions a password: %q", given.Intro())
	}
}

func TestAFailedSecondFactorAfterACustomPrimaryFactorNamesItOrItsStoredRow(t *testing.T) {
	parallel(t)

	t.Run("virtual factor uses DefaultName", func(t *testing.T) {
		var given keyring.SecurityNotice
		client := newApp(t, withTokens(func(cfg *keyring.Config) {
			cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
				given = notice

				return notice
			}
		}))
		id, _ := userWithApp(t, client, "taylor@example.test")
		fake := mailtest.New(client)

		b := browser(client, firefox)
		b.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id)}).AssertStatus(202)
		answer(b, "totp", "000000").AssertUnprocessable()

		if given.Type != "second_factor_failed" || given.Name != "Token" {
			t.Errorf("the notice was %+v, want Name=Token", given)
		}
		if len(emailsWithSubject(fake, "taylor@example.test", "Someone started signing in to your account")) != 1 {
			t.Errorf("the queued emails were %v", queuedTo(fake, "taylor@example.test"))
		}
	})

	t.Run("stored row uses the row name and cleans it", func(t *testing.T) {
		var given keyring.SecurityNotice
		client := newApp(t, withTokens(func(cfg *keyring.Config) {
			cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
				given = notice

				return notice
			}
		}))
		id, _ := userWithApp(t, client, "taylor@example.test")
		encrypted, err := crypt.EncryptString(client.Context(), "s3cret")
		if err != nil {
			t.Fatal(err)
		}
		row := addAuthenticator(t, client, id, db.Values{
			"factor": "token",
			"name":   "  <a href=\"https://evil.test\">Work\nBadge</a>  ",
			"secret": encrypted,
		})
		fake := mailtest.New(client)

		b := browser(client, firefox)
		b.PostJSON("/login/token", map[string]any{"token": tokenFor(t, client, id), "row": row}).AssertStatus(202)
		answer(b, "totp", "000000").AssertUnprocessable()

		if given.Type != "second_factor_failed" || given.Name != `<a href="https://evil.test">Work Badge</a>` {
			t.Errorf("the notice was %+v", given)
		}
		sent := emailsWithSubject(fake, "taylor@example.test", "Someone started signing in to your account")
		if len(sent) != 1 {
			t.Fatalf("the queued emails were %v", queuedTo(fake, "taylor@example.test"))
		}
		if strings.Contains(sent[0].HTML, `<a href="https://evil.test">`) || !strings.Contains(sent[0].HTML, `&lt;a href=&#34;https://evil.test&#34;&gt;Work Badge&lt;/a&gt;`) {
			t.Errorf("the HTML wasn't escaped: %q", sent[0].HTML)
		}
	})
}

func TestNoSecondFactorFailedEmailForFirstStepOrConfirmFailures(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Routes = true
	}), webRoutes(func(route *routing.Router) {
		route.Get("/protected", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) }).
			Middleware(keyring.RequireFreshVerification[user]{Within: time.Minute})
	}))
	id, _ := userWithApp(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, nil)
	fake := mailtest.New(client)

	// Wrong password (first step).
	b := browser(client, firefox)
	signIn(b, "taylor@example.test", wrong).AssertUnprocessable()

	// Wrong passkey alone (identifying first step).
	opts := loginOptions(t, b)
	badKey := newPasskey(t)
	signInWithPasskey(b, badKey.assert(t, opts)).AssertUnprocessable()

	// Complete login, travel past fresh window, then fail TOTP on /confirm.
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()
	client.Travel(2 * time.Minute)
	b.GetJSON("/protected").AssertStatus(423)
	b.PostJSON("/confirm/totp", map[string]any{"code": "000000"}).AssertUnprocessable()

	fake.AssertNothingSent()
}

func TestSecondFactorFailedOffStillLogsAndSkipsLocator(t *testing.T) {
	parallel(t)

	var asked atomic.Int32
	client := newApp(t, quick(locatedAt(countingLocated{&asked}), func(cfg *keyring.Config) {
		cfg.Notifications.Off = []string{"second_factor_failed"}
	}))
	fake := mailtest.New(client)
	userWithApp(t, client, "taylor@example.test")

	b := browser(client, firefox)
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", "000000").AssertUnprocessable()

	fake.AssertNothingSent()
	if asked.Load() != 0 {
		t.Errorf("the locator was asked %d times for a notice that is off", asked.Load())
	}
	if len(loggedOf(t, client, "second_factor_failed")) != 1 {
		t.Errorf("second_factor_failed wasn't logged")
	}
}

// --- recovery_code_used ---

func TestARecoveryCodeUsedEmailsTheUserWithHowManyAreLeft(t *testing.T) {
	parallel(t)

	var given keyring.SecurityNotice
	k := quick(locatedAt(fakeAt(t, keyring.Location{{Key: "country", Value: "GB"}})), func(cfg *keyring.Config) {
		cfg.SupportContact = "https://example.test/support"
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return notice
		}
	}).GreetUsing(byFirstName).TimezoneUsing(func(context.Context, *user) string { return "Europe/Amsterdam" })
	client := newApp(t, k)
	client.TravelTo(theMoment).FreezeSecond()
	fake := mailtest.New(client)
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)

	b := browser(client, firefox)
	passwordStep(t, b, "taylor@example.test")
	answer(b, "recovery", codes[0]).AssertOK()

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("%d emails were queued, want recovery_code_used", len(sent))
	}
	email := sent[0]
	if given.Type != "recovery_code_used" || given.Remaining != 7 {
		t.Errorf("the notice was %+v, want Remaining=7", given)
	}
	if email.Subject != "A recovery code was used" {
		t.Errorf("the subject is %q", email.Subject)
	}
	wantText := "Hello Taylor,\n\n" +
		"A recovery code was used to sign in to your account. You have 7 left.\n\n" +
		"When: Thu, Dec 3, 2026 8:41 PM\n\n" +
		"Device: Firefox on Windows\n\n" +
		"Location: United Kingdom\n\n" +
		"IP address: 192.0.2.1\n\n" +
		"If this wasn't you, change your password and check your sign-in methods straight away.\n\n" +
		"If this wasn't you and you need help, contact us: https://example.test/support"
	if email.Text != wantText {
		t.Errorf("the text is\n%q\nwant\n%q", email.Text, wantText)
	}
	wantHTML := "<p>Hello Taylor,</p>\n" +
		"<p>A recovery code was used to sign in to your account. You have 7 left.</p>\n" +
		"<p>When: Thu, Dec 3, 2026 8:41 PM</p>\n" +
		"<p>Device: Firefox on Windows</p>\n" +
		"<p>Location: United Kingdom</p>\n" +
		"<p>IP address: 192.0.2.1</p>\n" +
		"<p>If this wasn&#39;t you, change your password and check your sign-in methods straight away.</p>\n" +
		`<p>If this wasn&#39;t you and you need help, contact us: <a href="https://example.test/support">https://example.test/support</a></p>`
	if email.HTML != wantHTML {
		t.Errorf("the HTML is\n%q\nwant\n%q", email.HTML, wantHTML)
	}
}

func TestTheLastRecoveryCodeEmailsZeroLeftAndConfirmAlsoSendsIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Factors.RecoveryCodes = 2
	}), webRoutes(func(route *routing.Router) {
		route.Get("/protected", func(*web.Request) *web.Response { return web.JSON(map[string]any{"ok": true}) }).
			Middleware(keyring.RequireFreshVerification[user]{Within: time.Minute})
	}))
	fake := mailtest.New(client)
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)

	// First recovery code on login -> 1 left.
	b := browser(client, firefox)
	passwordStep(t, b, "taylor@example.test")
	answer(b, "recovery", codes[0]).AssertOK()

	// Second (last) recovery code on /confirm -> 0 left.
	client.Travel(2 * time.Minute)
	b.GetJSON("/protected").AssertStatus(423)
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertStatus(202)
	b.PostJSON("/confirm/recovery", map[string]any{"code": codes[1]}).AssertOK()

	sent := emailsWithSubject(fake, "taylor@example.test", "A recovery code was used")
	if len(sent) != 2 {
		t.Fatalf("%d emails were queued, want 2: %v", len(sent), sent)
	}
	if !strings.Contains(sent[0].Text, "You have 1 left.") || !strings.Contains(sent[1].Text, "You have 0 left.") {
		t.Errorf("the emails were:\n1: %q\n2: %q", sent[0].Text, sent[1].Text)
	}
}

func TestRecoveryCodeUsedOffStillLogs(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Notifications.Off = []string{"recovery_code_used"}
	}))
	fake := mailtest.New(client)
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)

	b := browser(client, firefox)
	passwordStep(t, b, "taylor@example.test")
	answer(b, "recovery", codes[0]).AssertOK()

	fake.AssertNothingSent()
	if len(loggedOf(t, client, "recovery_code_used")) != 1 {
		t.Errorf("recovery_code_used wasn't logged")
	}
}

// --- account_locked ---

func TestALockedAccountEmailsTheOwnerWithTheResetLinkWhenResetsAreOn(t *testing.T) {
	parallel(t)

	var given keyring.SecurityNotice
	k := passwords(passwordAction{}, locatedAt(fakeAt(t, keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}})), func(cfg *keyring.Config) {
		cfg.Limits.Consecutive = 2
		cfg.SupportContact = "help@example.test"
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return notice
		}
	}).GreetUsing(byFirstName).TimezoneUsing(func(context.Context, *user) string { return "America/New_York" })
	client := newApp(t, k)
	client.TravelTo(theMoment).FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	b := browser(client, firefox).WithHeader("Host", "evil.example")
	signIn(b, "taylor@example.test", wrong).AssertUnprocessable()
	if len(queuedTo(fake, "taylor@example.test")) != 0 {
		t.Fatalf("emailed before locking")
	}
	signIn(b, "taylor@example.test", wrong).AssertUnprocessable()
	// Further attempts after locking don't send another email.
	signIn(b, "taylor@example.test", wrong).AssertStatus(http.StatusTooManyRequests)

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("%d emails were queued, want 1 account_locked", len(sent))
	}
	email := sent[0]
	resetURL := appURL(client) + "/forgot-password"
	if given.Type != "account_locked" || given.URL != resetURL || given.Action() != "Reset your password" {
		t.Errorf("the notice was %+v, want URL=%s", given, resetURL)
	}
	if email.Subject != "Your account is locked" {
		t.Errorf("the subject is %q", email.Subject)
	}
	wantText := "Hello Taylor,\n\n" +
		"Too many failed attempts to sign in have locked your account. Reset your password to unlock it.\n\n" +
		"When: Thu, Dec 3, 2026 2:41 PM\n\n" +
		"Device: Firefox on Windows\n\n" +
		"Location: near Leeds, United Kingdom\n\n" +
		"IP address: 192.0.2.1\n\n" +
		"Reset your password: " + resetURL + "\n\n" +
		"If this wasn't you, change your password and check your sign-in methods straight away.\n\n" +
		"If this wasn't you and you need help, contact us: help@example.test"
	if email.Text != wantText {
		t.Errorf("the text is\n%q\nwant\n%q", email.Text, wantText)
	}
	wantHTML := "<p>Hello Taylor,</p>\n" +
		"<p>Too many failed attempts to sign in have locked your account. Reset your password to unlock it.</p>\n" +
		"<p>When: Thu, Dec 3, 2026 2:41 PM</p>\n" +
		"<p>Device: Firefox on Windows</p>\n" +
		"<p>Location: near Leeds, United Kingdom</p>\n" +
		"<p>IP address: 192.0.2.1</p>\n" +
		`<p><a href="` + resetURL + `">Reset your password</a></p>` + "\n" +
		"<p>If this wasn&#39;t you, change your password and check your sign-in methods straight away.</p>\n" +
		`<p>If this wasn&#39;t you and you need help, contact us: <a href="mailto:help@example.test">help@example.test</a></p>`
	if email.HTML != wantHTML {
		t.Errorf("the HTML is\n%q\nwant\n%q", email.HTML, wantHTML)
	}
}

func TestALockedAccountLeavesOutTheResetButtonWithoutPasswordRequestRouteAndHonoursPrefixAndLinkRoot(t *testing.T) {
	parallel(t)

	t.Run("no reset route", func(t *testing.T) {
		var given keyring.SecurityNotice
		client := newApp(t, quick(func(cfg *keyring.Config) {
			cfg.Limits.Consecutive = 2
			cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
				given = notice

				return notice
			}
		}))
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		b := browser(client, firefox)
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()

		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 || given.URL != "" || strings.Contains(sent[0].Text, "Reset your password:") || strings.Contains(sent[0].HTML, "<a ") {
			t.Errorf("got notice %+v, emails %v", given, sent)
		}
	})

	t.Run("prefix and LinkRoot", func(t *testing.T) {
		client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
			cfg.Prefix = "/account"
			cfg.Limits.Consecutive = 2
			cfg.LinkRoot = func(context.Context) string { return "https://app.example.test/" }
		}))
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		b := browser(client, firefox).WithHeader("Host", "evil.example")
		b.PostJSON("/account/login", map[string]any{"email": "taylor@example.test", "password": wrong}).AssertUnprocessable()
		b.PostJSON("/account/login", map[string]any{"email": "taylor@example.test", "password": wrong}).AssertUnprocessable()

		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 || !strings.Contains(sent[0].Text, "Reset your password: https://app.example.test/account/forgot-password") || strings.Contains(sent[0].Text, "evil.example") {
			t.Errorf("the emails were %v", sent)
		}
	})

	t.Run("panicking LinkRoot still sends without the button", func(t *testing.T) {
		client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
			cfg.Limits.Consecutive = 2
			cfg.LinkRoot = func(context.Context) string { panic("no root") }
		}))
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		b := browser(client, firefox)
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()

		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 || strings.Contains(sent[0].Text, "Reset your password:") {
			t.Errorf("the emails were %v, want account_locked without button", sent)
		}
		client.AssertReported(keyring.ErrNoticePanickedForTest)
	})
}

func TestALockedAccountSendsNoEmailForAnUnknownNameOrWhenOff(t *testing.T) {
	parallel(t)

	t.Run("unknown name", func(t *testing.T) {
		client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
			cfg.Limits.Consecutive = 2
		}))
		fake := mailtest.New(client)

		b := browser(client, firefox)
		signIn(b, "nobody@example.test", wrong).AssertUnprocessable()
		signIn(b, "nobody@example.test", wrong).AssertUnprocessable()

		fake.AssertNothingSent()
	})

	t.Run("turned off", func(t *testing.T) {
		var asked atomic.Int32
		client := newApp(t, passwords(passwordAction{}, locatedAt(countingLocated{&asked}), func(cfg *keyring.Config) {
			cfg.Limits.Consecutive = 2
			cfg.Notifications.Off = []string{"account_locked"}
		}))
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		b := browser(client, firefox)
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()

		fake.AssertNothingSent()
		if asked.Load() != 0 {
			t.Errorf("the locator was asked %d times for a notice that is off", asked.Load())
		}
		if len(loggedOf(t, client, "account_locked")) != 1 {
			t.Errorf("account_locked wasn't logged")
		}
	})
}

// blockingMailbox blocks Send until release is closed, signaling started
// when Send begins, to verify that a refused sign in returns before a sync
// queue finishes sending account_locked.
type blockingMailbox struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	emails  []*mail.Email
}

func (m *blockingMailbox) Send(_ context.Context, email *mail.Email) error {
	m.once.Do(func() { close(m.started) })
	<-m.release
	m.mu.Lock()
	m.emails = append(m.emails, email)
	m.mu.Unlock()

	return nil
}

func TestAccountLockedIsQueuedAndSentInTheBackgroundOnSyncQueues(t *testing.T) {
	parallel(t)

	t.Run("queued on database queue", func(t *testing.T) {
		box := &mailbox{}
		client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
			cfg.Limits.Consecutive = 2
		}), queuedToTheDatabase(box)...)
		createUser(t, client, "taylor@example.test")

		b := browser(client, firefox)
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()
		signIn(b, "taylor@example.test", wrong).AssertUnprocessable()

		if len(box.to("taylor@example.test")) != 0 {
			t.Errorf("sent directly instead of queued: %v", box.to("taylor@example.test"))
		}
		if count, err := db.Table("jobs").Count(client.Context()); err != nil || count != 1 {
			t.Errorf("%d jobs in jobs table (%v), want 1 queued account_locked email", count, err)
		}
	})

	t.Run("sync queue does not block the refused sign-in response", func(t *testing.T) {
		box := &blockingMailbox{started: make(chan struct{}), release: make(chan struct{})}
		// Use a real HTTP server so we observe the HTTP response returning
		// before the background sync-queue mailer is unblocked.
		var handler http.Handler
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			handler.ServeHTTP(w, r)
		}))
		defer srv.Close()

		app, err := laravel.New(laravel.Options{
			Env: config.NewEnv(map[string]string{
				"APP_KEY":          "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
				"APP_URL":          srv.URL,
				"DATABASE_URL":     "sqlite::memory:",
				"BCRYPT_ROUNDS":    "4",
				"QUEUE_CONNECTION": "sync",
				"MAIL_MAILER":      "blocking",
			}),
			Drivers:    []db.Driver{sqlite.Driver},
			Packages:   []laravel.Package{passwords(passwordAction{}, func(cfg *keyring.Config) { cfg.Limits.Consecutive = 2 })},
			Migrations: appMigrations,
			Mailers:    map[string]mail.Transport{"blocking": box},
		})
		if err != nil {
			t.Fatal(err)
		}
		handler = app
		defer func() {
			// Release before closing so graceful shutdown finishes promptly.
			select {
			case <-box.release:
			default:
				close(box.release)
			}
			_ = app.Close()
		}()
		ctx := app.Context(context.Background())
		if err := app.Call(ctx, console.New(nil, io.Discard, io.Discard), "migrate", "--force"); err != nil {
			t.Fatal(err)
		}
		pw, err := hash.Make(ctx, password)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.Table("users").Insert(ctx, db.Values{
			"name": "Taylor", "email": "taylor@example.test", "password": pw, "email_verified_at": time.Now().UTC(),
		}); err != nil {
			t.Fatal(err)
		}

		// Prime CSRF session cookie on a GET so POST /login passes CSRF.
		getReq, err := http.NewRequest(http.MethodGet, srv.URL+"/login", nil)
		if err != nil {
			t.Fatal(err)
		}
		getReq.Header.Set("Accept", "application/json")
		getResp, err := srv.Client().Do(getReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = getResp.Body.Close()
		cookies := getResp.Cookies()

		post := func() (int, string) {
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/login", strings.NewReader(`{"email":"taylor@example.test","password":"wrong"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Origin", srv.URL)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("User-Agent", firefox)
			for _, c := range cookies {
				req.AddCookie(c)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			return resp.StatusCode, string(body)
		}

		if got, body := post(); got != http.StatusUnprocessableEntity {
			t.Fatalf("first attempt status = %d, want 422 (%s)", got, body)
		}
		// Second attempt locks the account. If the sync mailer ran on the
		// request goroutine, this HTTP call would deadlock because box.release
		// is still open!
		if got, body := post(); got != http.StatusUnprocessableEntity {
			t.Fatalf("locking attempt status = %d, want 422 (%s)", got, body)
		}

		select {
		case <-box.started:
		case <-time.After(5 * time.Second):
			t.Fatal("background account_locked email never started sending")
		}
		close(box.release)
		if err := app.WaitBackground(ctx); err != nil {
			t.Fatal(err)
		}
		box.mu.Lock()
		defer box.mu.Unlock()
		if len(box.emails) != 1 || box.emails[0].Subject != "Your account is locked" {
			t.Fatalf("background emails = %v, want account_locked", box.emails)
		}
	})
}

// --- clone_suspected ---

func TestASuspectedCloneStartsOffByDefaultAndStaysOffWhenOtherNoticesAreTurnedOff(t *testing.T) {
	parallel(t)

	for name, configure := range map[string]func(cfg *keyring.Config){
		"default":             func(*keyring.Config) {},
		"other notice in Off": func(cfg *keyring.Config) { cfg.Notifications.Off = []string{"new_device"} },
		"in both On and Off": func(cfg *keyring.Config) {
			cfg.Notifications.On = []string{"clone_suspected"}
			cfg.Notifications.Off = []string{"clone_suspected"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int32
			client := newApp(t, quick(locatedAt(countingLocated{&asked}), configure))
			fake := mailtest.New(client)
			id := createUser(t, client, "taylor@example.test")
			key := newPasskey(t)
			key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.Counter = 5 })

			b := browser(client, firefox)
			key.counter = 4
			refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))

			fake.AssertNothingSent()
			if asked.Load() != 0 {
				t.Errorf("the locator was asked %d times while clone_suspected is off", asked.Load())
			}
			if len(loggedOf(t, client, "clone_suspected")) != 1 {
				t.Errorf("clone_suspected wasn't logged")
			}
		})
	}
}

func TestASuspectedCloneEmailsTheOwnerWhenTurnedOn(t *testing.T) {
	parallel(t)

	var given keyring.SecurityNotice
	k := quick(locatedAt(fakeAt(t, keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}})), func(cfg *keyring.Config) {
		cfg.SupportContact = "help@example.test"
		cfg.Notifications.On = []string{"clone_suspected"}
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return notice
		}
	}).GreetUsing(byFirstName).TimezoneUsing(func(context.Context, *user) string { return "America/New_York" })
	client := newApp(t, k)
	client.TravelTo(theMoment).FreezeSecond()
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	row := key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.Counter = 5 })
	if _, err := db.Table("keyring_authenticators").Where("id", "=", row).Update(client.Context(), db.Values{
		"name": `YubiKey <a href="https://evil.test">5</a>`,
	}); err != nil {
		t.Fatal(err)
	}

	b := browser(client, firefox)
	key.counter = 4
	refusedPasskey(t, signInWithPasskey(b, key.assert(t, loginOptions(t, b))))

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("%d emails were queued, want clone_suspected", len(sent))
	}
	email := sent[0]
	if given.Type != "clone_suspected" || given.Name != `YubiKey <a href="https://evil.test">5</a>` {
		t.Errorf("the notice was %+v", given)
	}
	if email.Subject != "A security key may have been copied" {
		t.Errorf("the subject is %q", email.Subject)
	}
	wantText := "Hello Taylor,\n\n" +
		`"YubiKey <a href="https://evil.test">5</a>" answered with an out-of-date counter, which can mean it was copied. We refused the sign-in.` + "\n\n" +
		"When: Thu, Dec 3, 2026 2:41 PM\n\n" +
		"Device: Firefox on Windows\n\n" +
		"Location: near Leeds, United Kingdom\n\n" +
		"IP address: 192.0.2.1\n\n" +
		"If this wasn't you, change your password and check your sign-in methods straight away.\n\n" +
		"If this wasn't you and you need help, contact us: help@example.test"
	if email.Text != wantText {
		t.Errorf("the text is\n%q\nwant\n%q", email.Text, wantText)
	}
	if !strings.Contains(email.HTML, `<p>&#34;YubiKey &lt;a href=&#34;https://evil.test&#34;&gt;5&lt;/a&gt;&#34; answered with an out-of-date counter, which can mean it was copied. We refused the sign-in.</p>`) ||
		strings.Contains(email.HTML, `<a href="https://evil.test">`) {
		t.Errorf("the HTML wasn't escaped properly: %q", email.HTML)
	}
}

func TestASuspectedCloneAtTheChallengeEmailsBothCloneSuspectedAndSecondFactorFailed(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Notifications.On = []string{"clone_suspected"}
	}))
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	key.add(t, client, id, func(record *keyring.PasskeyRecord) { record.Counter = 7 })

	b := browser(client, firefox)
	passwordStep(t, b, "taylor@example.test")
	key.counter = 6
	b.PostJSON("/login/challenge/passkey", map[string]any{"credential": key.assert(t, challengeOptions(t, b, "/login/challenge"))}).
		AssertUnprocessable()

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 2 || sent[0].Subject != "A security key may have been copied" || sent[1].Subject != "Someone entered your password" {
		t.Fatalf("the emails queued were %v, want clone_suspected then second_factor_failed", sent)
	}
}

// --- rate limiting, per-kind caps, Mail override, and unverified addresses ---

func TestEachOfTheFourSecurityEmailsIsCappedPerKindAndAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.Notices = 2
		cfg.Limits.NoticesPer = time.Hour
		cfg.Notifications.On = []string{"clone_suspected"}
	}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	u := &user{ID: id, Name: "Taylor", Email: "taylor@example.test"}
	ctx := client.Context()

	for range 3 {
		if err := event.Dispatch(ctx, keyring.FactorFailed[user]{User: u, Factor: "totp", Purpose: "login", FirstFactor: "password"}); err != nil {
			t.Fatal(err)
		}
		if err := event.Dispatch(ctx, keyring.RecoveryCodeUsed[user]{User: u, Remaining: 5}); err != nil {
			t.Fatal(err)
		}
		if err := event.Dispatch(ctx, keyring.AccountLocked[user]{User: u, Factor: "password"}); err != nil {
			t.Fatal(err)
		}
		if err := event.Dispatch(ctx, keyring.CloneSuspected[user]{User: u, Factor: "passkey", Name: "Key"}); err != nil {
			t.Fatal(err)
		}
	}

	for kind, subject := range map[string]string{
		"second_factor_failed": "Someone entered your password",
		"recovery_code_used":   "A recovery code was used",
		"account_locked":       "Your account is locked",
		"clone_suspected":      "A security key may have been copied",
	} {
		if got := len(emailsWithSubject(fake, "taylor@example.test", subject)); got != 2 {
			t.Errorf("%s sent %d emails, want 2", kind, got)
		}
		if got := len(loggedOf(t, client, kind)); got != 3 {
			t.Errorf("%s logged %d entries, want all 3", kind, got)
		}
		sum := sha1.Sum([]byte(kind + `|App\Models\User:` + strconv.FormatInt(id, 10)))
		if count, ok, err := cache.Get[int64](ctx, "keyring-notice:"+hex.EncodeToString(sum[:])); err != nil || !ok || count != 2 {
			t.Errorf("%s cache count is %d (%v, %v), want 2", kind, count, ok, err)
		}
	}

	// After the window passes, each kind can be sent again.
	client.Travel(time.Hour + time.Second)
	if err := event.Dispatch(ctx, keyring.AccountLocked[user]{User: u, Factor: "password"}); err != nil {
		t.Fatal(err)
	}
	if got := len(emailsWithSubject(fake, "taylor@example.test", "Your account is locked")); got != 3 {
		t.Errorf("account_locked sent %d emails after window elapsed, want 3", got)
	}
}

func TestUnverifiedUsersReceiveNoneOfTheFourSecurityEmailsWhenVerificationIsOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.EmailVerification = true
		cfg.Notifications.On = []string{"clone_suspected"}
	}))
	fake := mailtest.New(client)
	id := unverifiedUser(t, client, "ada@example.test")
	u := &user{ID: id, Name: "Ada", Email: "ada@example.test"}
	ctx := client.Context()

	_ = event.Dispatch(ctx, keyring.FactorFailed[user]{User: u, Factor: "totp", Purpose: "login", FirstFactor: "password"})
	_ = event.Dispatch(ctx, keyring.RecoveryCodeUsed[user]{User: u, Remaining: 7})
	_ = event.Dispatch(ctx, keyring.AccountLocked[user]{User: u, Factor: "password"})
	_ = event.Dispatch(ctx, keyring.CloneSuspected[user]{User: u, Factor: "passkey", Name: "Key"})

	fake.AssertNothingSent()
}

func TestNotificationsMailReplacesAllFourSecurityEmails(t *testing.T) {
	parallel(t)

	var seen []string
	var mu sync.Mutex
	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Notifications.On = []string{"clone_suspected"}
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			mu.Lock()
			seen = append(seen, notice.Type)
			mu.Unlock()

			return mail.Message{
				Subject: "Custom: " + notice.Type,
				Text:    notice.Subject() + " | " + notice.Intro() + " | " + notice.URL,
			}
		}
	}))
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	u := &user{ID: id, Name: "Taylor", Email: "taylor@example.test"}
	ctx := client.Context()

	_ = event.Dispatch(ctx, keyring.FactorFailed[user]{User: u, Factor: "totp", Purpose: "login", FirstFactor: "password"})
	_ = event.Dispatch(ctx, keyring.RecoveryCodeUsed[user]{User: u, Remaining: 4})
	_ = event.Dispatch(ctx, keyring.AccountLocked[user]{User: u, Factor: "password"})
	_ = event.Dispatch(ctx, keyring.CloneSuspected[user]{User: u, Factor: "passkey", Name: "My Key"})

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 4 {
		t.Fatalf("%d emails were queued, want 4: %v", len(sent), sent)
	}
	if strings.Join(seen, ",") != "second_factor_failed,recovery_code_used,account_locked,clone_suspected" {
		t.Errorf("Notifications.Mail saw %v", seen)
	}
	if !strings.Contains(sent[1].Text, "You have 4 left.") {
		t.Errorf("recovery_code_used custom mail: %q", sent[1].Text)
	}
	if !strings.Contains(sent[2].Text, appURL(client)+"/forgot-password") {
		t.Errorf("account_locked custom mail: %q", sent[2].Text)
	}
	if !strings.Contains(sent[3].Text, `"My Key" answered`) {
		t.Errorf("clone_suspected custom mail: %q", sent[3].Text)
	}
}

func TestSecondFactorFailedBlankMatchedNameDoesNotReportPasswordOrOtherRow(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(ssoOn))
	p := newIdP(t, client)
	id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1", email: "taylor@idp.test"})
	addApp(t, client, id, appSecret, "sha1")
	ctx := client.Context()

	if _, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Where("factor", "=", "sso").Update(ctx, db.Values{
		"name": "   \n\t  ",
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(ctx, db.Values{
		"id": "01JZZZZZZZZZZZZZZZZZZZZZZ2", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "sso", "name": "Other Provider", "confirmed_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	fake := mailtest.New(client)
	b := browser(client, firefox)
	authorize := startSSO(t, b, "")
	b.GetJSON(p.signIn(authorize, account{subject: "sub-1", email: "taylor@idp.test"})).AssertStatus(202)
	answer(b, "totp", "000000").AssertUnprocessable()

	sent := emailsWithSubject(fake, "taylor@example.test", "Someone started signing in to your account")
	if len(sent) != 1 {
		t.Fatalf("the emails queued were %v, want non-password second_factor_failed", queuedTo(fake, "taylor@example.test"))
	}
	if strings.Contains(sent[0].Text, "Other Provider") {
		t.Errorf("email leaked sibling authenticator name: %q", sent[0].Text)
	}
	if !strings.Contains(sent[0].Text, "sso") {
		t.Errorf("email should fall back to factor key: %q", sent[0].Text)
	}
}
