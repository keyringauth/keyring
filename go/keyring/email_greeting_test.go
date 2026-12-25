package keyring_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/mail"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

// "Greeting the Reader by Name" in docs/go/security-log-and-emails.md, as
// the PHP package's tests/Feature/EmailGreetingTest.php has it. Keyring's
// emails here have no greeting of Laravel's ("Hello!"), so an email
// without a name has none.

// greetedEmails are Keyring's own emails of every type it sends, from
// what Keyring gives them, with the greeting.
func greetedEmails(greeting string) map[string]mail.Mailable {
	emails := map[string]mail.Mailable{
		"verification_code":    keyring.VerificationCode{Code: "12345678", Minutes: 10, Greeting: greeting},
		"confirm_email_change": keyring.AccountEmail{Type: "confirm_email_change", URL: "https://example.test/link", ExpiresIn: "1 day from now", Greeting: greeting},
		"email_change_notice":  keyring.AccountEmail{Type: "email_change_notice", Email: "n•••@example.test", RevertURL: "https://example.test/revert", Greeting: greeting},
		"email_address_in_use": keyring.AccountEmail{Type: "email_address_in_use", Greeting: greeting},
		"already_registered":   keyring.AccountEmail{Type: "already_registered", URL: "https://example.test/login", Greeting: greeting},
	}
	for _, notice := range []string{
		"new_device", "password_changed", "password_removed", "password_outcome_unknown",
		"authenticator_added", "authenticator_removed", "second_factor_failed", "recovery_code_used",
		"recovery_codes_generated", "suspicious_activity", "account_locked", "clone_suspected",
		"email_changed", "email_change_reverted",
	} {
		emails[notice] = keyring.SecurityNotice{
			Type: notice, When: "Mon, Nov 30, 2026 3:04 PM", Device: "Firefox on Windows", IP: "127.0.0.1",
			Name: "YubiKey", Reasons: "A new country.", URL: "https://example.test/link", Greeting: greeting,
		}
	}

	return emails
}

// byFirstName greets a user by the first name, as an application might
// take it from the full one, and a bare address by nothing.
func byFirstName(_ context.Context, u *user, _ string) string {
	if u == nil {
		return ""
	}
	first, _, _ := strings.Cut(u.Name, " ")

	return first
}

// greetingFor is the greeting Keyring gives the user. It needs no
// application: one app per test, as a second one on PostgreSQL waits on
// the first's refreshed database.
func greetingFor(t testing.TB, k *keyring.Keyring[user], u *user, address string) string {
	t.Helper()

	return k.Greeting(context.Background(), u, address)
}

func TestEveryEmailHasNoGreetingUntilTheAppGivesAName(t *testing.T) {
	parallel(t)

	taylor := &user{Name: "Taylor Smith", Email: "taylor@example.test"}
	if greeting := greetingFor(t, quick(), taylor, taylor.Email); greeting != "" {
		t.Errorf("without GreetUsing the greeting is %q", greeting)
	}

	for kind, email := range greetedEmails("") {
		built := email.Build(t.Context())
		if strings.Contains(built.Text, "Hello") || strings.Contains(built.HTML, "Hello") {
			t.Errorf("%s has a greeting: %q", kind, built.Text)
		}
	}
}

func TestEveryEmailKeyringBuildsGreetsTheReaderByTheNameTheAppGives(t *testing.T) {
	parallel(t)

	taylor := &user{Name: "Taylor Smith", Email: "taylor@example.test"}
	if greeting := greetingFor(t, quick().GreetUsing(byFirstName), taylor, taylor.Email); greeting != "Hello Taylor," {
		t.Errorf("the greeting is %q", greeting)
	}

	for kind, email := range greetedEmails("Hello Taylor,") {
		built := email.Build(t.Context())
		if !strings.HasPrefix(built.Text, "Hello Taylor,\n\n") || !strings.HasPrefix(built.HTML, "<p>Hello Taylor,</p>\n") {
			t.Errorf("%s opens with %q and %q", kind, built.Text, built.HTML)
		}
	}
}

func TestASecurityNoticeGreetsTheUserItsFor(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices).GreetUsing(byFirstName))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || !strings.HasPrefix(sent[0].Text, "Hello Taylor,\n\nYour account was just signed in to") ||
		!strings.HasPrefix(sent[0].HTML, "<p>Hello Taylor,</p>\n") {
		t.Errorf("the user was queued %v", sent)
	}
}

func TestAnEmailedCodeGreetsTheUserItsFor(t *testing.T) {
	parallel(t)

	client, fake := codingWith(t, nil, &texts{}, nil)
	keyring.From[user](client.Context()).GreetUsing(byFirstName)
	id := createUser(t, client, "taylor@example.test")
	addStep(t, client, id, "email-code", nil, 0)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.PostJSON("/login/challenge/email-code/send", map[string]any{}).AssertOK()

	if sent := codesTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].Greeting != "Hello Taylor," || !strings.HasPrefix(sent[0].Build(client.Context()).Text, "Hello Taylor,\n\nYour verification code is ") {
		t.Errorf("the code's email is %v", sent)
	}
}

// bareAsThere greets a user by the first name, and a bare address as
// "there", keeping each address it's given.
func bareAsThere(bare *[]string) func(ctx context.Context, u *user, address string) string {
	var mu sync.Mutex

	return func(ctx context.Context, u *user, address string) string {
		if u != nil {
			return byFirstName(ctx, u, address)
		}
		mu.Lock()
		defer mu.Unlock()
		*bare = append(*bare, address)

		return "there"
	}
}

func TestAnEmailChangesEmailsGiveTheGreetingEachBareAddress(t *testing.T) {
	var bare []string
	client, fake := changingEmails(t, emailChanges().GreetUsing(bareAsThere(&bare)))
	createUser(t, client, "taylor@example.test")
	askFor(t, signedInBrowser(t, client, "Browser 1"), "new@example.test")

	for address, subject := range map[string]string{"new@example.test": "Confirm your new email address", "taylor@example.test": "Your email address is being changed"} {
		if sent := sentTo(fake, address); len(sent) != 1 || sent[0].Subject != subject || !strings.HasPrefix(sent[0].Text, "Hello there,\n\n") {
			t.Errorf("%s was sent %v", address, sent)
		}
	}
	if strings.Join(bare, " ") != "new@example.test taylor@example.test" {
		t.Errorf("the bare addresses greeted were %v", bare)
	}
}

func TestATakenAddressIsGreetedAsABareAddress(t *testing.T) {
	var bare []string
	client, fake := changingEmails(t, emailChanges().GreetUsing(bareAsThere(&bare)))
	createUser(t, client, "owner@example.test")
	createUser(t, client, "taylor@example.test")
	askFor(t, signedInBrowser(t, client, "Browser 1"), "owner@example.test")

	if sent := sentTo(fake, "owner@example.test"); len(sent) != 1 || !strings.HasPrefix(sent[0].Text, "Hello there,\n\nSomeone tried to change another account") {
		t.Errorf("the owner was sent %v", sent)
	}
}

func TestAnAddressRegisteredAgainIsGreetedAsABareAddress(t *testing.T) {
	var bare []string
	box := &mailbox{}
	client := newApp(t, registering(registrar{}).GreetUsing(bareAsThere(&bare)), queuedToTheDatabase(box)...)
	createUser(t, client, "taylor@example.test")
	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()

	if sent := box.to("taylor@example.test"); len(sent) != 1 || !strings.HasPrefix(sent[0].Text, "Hello there,\n\nSomeone tried to create an account") {
		t.Errorf("the address was sent %v", sent)
	}
}

func TestAnEmailToABareAddressHasNoGreetingUnlessTheAppHasANameForIt(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges().GreetUsing(byFirstName))
	createUser(t, client, "taylor@example.test")
	askFor(t, signedInBrowser(t, client, "Browser 1"), "new@example.test")

	for _, sent := range append(sentTo(fake, "new@example.test"), sentTo(fake, "taylor@example.test")...) {
		if strings.Contains(sent.Text, "Hello") {
			t.Errorf("the email to a bare address says %q", sent.Text)
		}
	}
}

func TestAnAppliedChangesNoticesGreetTheUserAndTheBareAddressApart(t *testing.T) {
	parallel(t)

	greet := func(ctx context.Context, u *user, address string) string {
		if u == nil {
			return "there"
		}

		return byFirstName(ctx, u, address)
	}
	client, fake := changingEmails(t, emailChanges().GreetUsing(greet))
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).AssertJSONPath("status", "email-changed")
	revert := changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/revert/")
	client.Travel(time.Minute)
	pressLink(t, browser(client, "Owner"), revert).AssertJSONPath("status", "email-change-reverted")

	greeted := map[string]string{}
	for _, address := range []string{"new@example.test", "taylor@example.test"} {
		for _, queued := range queuedTo(fake, address) {
			first, _, _ := strings.Cut(queued.Text, "\n")
			greeted[address+" "+queued.Subject] = first
		}
	}
	want := map[string]string{
		// The user, at the new address, then the old one taken back.
		"new@example.test Your email address was changed":          "Hello Taylor,",
		"taylor@example.test Your email address change was undone": "Hello Taylor,",
		"taylor@example.test Your email address was changed":       "Hello there,",
		"new@example.test Your email address change was undone":    "Hello there,",
	}
	for email, greeting := range want {
		if greeted[email] != greeting {
			t.Errorf("%s opens with %q, want %q (all: %v)", email, greeted[email], greeting, greeted)
		}
	}
}

// markup is a name that would be a link, markup and an image if it
// reached HTML, or a Markdown template, as it is.
const markup = "Taylor\n  [Reset your password](https://evil.example) <b>now</b> ![x](https://evil.example/x.png)"

func TestTheNameIsOnePlainLineInEveryEmailSoItCantAddALinkOrMarkup(t *testing.T) {
	parallel(t)

	line := "Taylor [Reset your password](https://evil.example) <b>now</b> ![x](https://evil.example/x.png)"
	greeting := greetingFor(t, quick().GreetUsing(func(context.Context, *user, string) string { return markup }), &user{}, "taylor@example.test")
	if greeting != "Hello "+line+"," {
		t.Fatalf("the greeting is %q", greeting)
	}

	for kind, email := range greetedEmails(greeting) {
		built := email.Build(t.Context())
		if strings.Contains(built.HTML, `href="https://evil.example"`) || strings.Contains(built.HTML, `src="https://evil.example/x.png"`) || strings.Contains(built.HTML, "<b>now") ||
			!strings.Contains(built.HTML, "<p>Hello Taylor [Reset your password](https://evil.example) &lt;b&gt;now&lt;/b&gt;") {
			t.Errorf("%s's HTML is %q", kind, built.HTML)
		}
		if !strings.HasPrefix(built.Text, "Hello "+line+",\n\n") {
			t.Errorf("%s's text is %q", kind, built.Text)
		}
	}

	// Control and format characters go, such as a bidi override that would
	// make the line read backwards, but not the joiners names and emoji need.
	controls := "Tay\u202Elor\x00 \u200BSmith \U0001F469\u200D\U0001F4BB"
	if greeting := greetingFor(t, quick().GreetUsing(func(context.Context, *user, string) string { return controls }), &user{}, ""); greeting != "Hello Taylor Smith \U0001F469\u200D\U0001F4BB," {
		t.Errorf("the greeting is %q", greeting)
	}
}

func TestANameIsCutTo100Characters(t *testing.T) {
	parallel(t)

	for given, want := range map[string]string{
		strings.Repeat("a", 99) + "bcdef": "Hello " + strings.Repeat("a", 99) + "b...,",
		strings.Repeat("a", 100):          "Hello " + strings.Repeat("a", 100) + ",",
	} {
		if greeting := greetingFor(t, quick().GreetUsing(func(context.Context, *user, string) string { return given }), &user{}, ""); greeting != want {
			t.Errorf("%q greets as %q, want %q", given, greeting, want)
		}
	}
}

func TestANamesLengthIsCountedOnceItsSpacesAreSquishedSoPaddingDoesntCutIt(t *testing.T) {
	parallel(t)

	padded := strings.Repeat(" ", 120) + "Taylor" + strings.Repeat(" ", 120) + "\n Otwell"

	if greeting := greetingFor(t, quick().GreetUsing(func(context.Context, *user, string) string { return padded }), &user{}, ""); greeting != "Hello Taylor Otwell," {
		t.Errorf("the greeting is %q", greeting)
	}
}

func TestAnEmptyNameHasNoGreeting(t *testing.T) {
	parallel(t)

	for _, name := range []string{"", " \n\t ", "​"} {
		if greeting := greetingFor(t, quick().GreetUsing(func(context.Context, *user, string) string { return name }), &user{}, ""); greeting != "" {
			t.Errorf("%q greets as %q", name, greeting)
		}
	}
}

func TestTheEmailGoesWithoutAGreetingWhenTheAppsFunctionPanics(t *testing.T) {
	var reported []error
	client, fake := changingEmails(t, emailChanges().GreetUsing(func(_ context.Context, u *user, _ string) string {
		// A bare address has no user, so reading its name panics.
		return u.Name
	}), reportsInto(&reported))
	createUser(t, client, "taylor@example.test")

	askFor(t, signedInBrowser(t, client, "Browser 1"), "new@example.test")

	if sent := sentTo(fake, "taylor@example.test"); len(sent) != 1 || !strings.HasPrefix(sent[0].Text, "Someone asked to change the email address") {
		t.Errorf("the notice was %v", sent)
	}
	if !anyReported(reported, "the GreetUsing function panicked") {
		t.Errorf("the panic wasn't reported: %v", reported)
	}
}

func TestTheResetAndVerificationLinksAreGreetedByTheAppsOwnEmail(t *testing.T) {
	parallel(t)

	// Laravel's wording, which Keyring's own keep, has no greeting.
	for _, kind := range []string{"reset_password", "verify_email"} {
		if built := (keyring.AccountEmail{Type: kind, URL: "https://example.test/link", Greeting: "Hello Taylor,"}).Build(t.Context()); strings.Contains(built.Text, "Hello") {
			t.Errorf("Keyring's own %s says %q", kind, built.Text)
		}
	}

	box := &mailbox{}
	k := passwords(passwordAction{}, revealing, func(cfg *keyring.Config) {
		cfg.Features.Registration = true
		cfg.Features.EmailVerification = true
		cfg.Notifications.AccountMail = func(ctx context.Context, email keyring.AccountEmail) mail.Mailable {
			built := email.Build(ctx)
			built.Text = email.Greeting + "\n\n" + built.Text

			return built
		}
	}).CreateUsersWith(registrar{}).GreetUsing(byFirstName)
	client := newApp(t, k, queuedToTheDatabase(box)...)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()
	browser(client, "Browser 2").PostJSON("/register", registration("ada@example.test")).AssertOK()

	if sent := box.to("taylor@example.test"); len(sent) != 1 || !strings.HasPrefix(sent[0].Text, "Hello Taylor,\n\nYou are receiving this email") {
		t.Errorf("the reset link's email was %v", sent)
	}
	if sent := box.to("ada@example.test"); len(sent) != 1 || !strings.HasPrefix(sent[0].Text, "Hello Ada,\n\nPlease click the button below") {
		t.Errorf("the verification link's email was %v", sent)
	}
}

func TestAnEmailOfTheAppsOwnIsGivenTheSameGreeting(t *testing.T) {
	var greeted []string
	var mu sync.Mutex
	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			mu.Lock()
			defer mu.Unlock()
			greeted = append(greeted, notice.Greeting)

			return mail.Message{Subject: notice.Subject(), Text: notice.Greeting + " here's some news"}
		}
	}).GreetUsing(byFirstName))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	mu.Lock()
	defer mu.Unlock()
	if strings.Join(greeted, "|") != "Hello Taylor," {
		t.Errorf("the application's email was given %v", greeted)
	}
	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].Text != "Hello Taylor, here's some news" {
		t.Errorf("the user was queued %v", sent)
	}
}
