package keyring_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/queue"

	keyring "keyringauth.com/go"
)

// The account emails (the verification link, the note to a taken address
// and the reset link) are sent with the mailer off the request's
// goroutine (r.Background), never waited on for the answer, as the PHP
// package's Laravel sends VerifyEmail, ResetPassword and
// AlreadyRegistered, none of them queued: a queued one would keep its link
// in the jobs table, and in failed_jobs when sending fails.

// mailbox is a mail transport that keeps what it's given, or refuses it.
type mailbox struct {
	mu      sync.Mutex
	emails  []*mail.Email
	refused error
}

func (m *mailbox) Send(_ context.Context, email *mail.Email) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refused != nil {
		return m.refused
	}
	m.emails = append(m.emails, email)

	return nil
}

// to are the emails given for the address.
func (m *mailbox) to(address string) []*mail.Email {
	m.mu.Lock()
	defer m.mu.Unlock()
	var found []*mail.Email
	for _, email := range m.emails {
		if email.HasTo(address) {
			found = append(found, email)
		}
	}

	return found
}

// queuedToTheDatabase is an application whose mailer is the mailbox and
// whose queue is the database's jobs table, with no worker: whatever is
// queued stays in it.
func queuedToTheDatabase(box *mailbox) []laraveltest.Option {
	return []laraveltest.Option{
		laraveltest.Env(map[string]string{"QUEUE_CONNECTION": "database", "MAIL_MAILER": "mailbox"}),
		laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Mailers = map[string]mail.Transport{"mailbox": box}
			options.Migrations = append(options.Migrations, db.Migration{Name: "0001_01_01_000002_create_jobs_table", Run: queue.CreateTables})
		}),
	}
}

// assertNoJobHolds fails when a job in the jobs table, or a failed one,
// holds the text.
func assertNoJobHolds(t testing.TB, client *laraveltest.Client, text string) {
	t.Helper()

	for _, table := range []string{"jobs", "failed_jobs"} {
		payloads, err := db.Table(table).Pluck[string](client.Context(), "payload")
		if err != nil {
			t.Fatal(err)
		}
		for _, payload := range payloads {
			if strings.Contains(payload, text) {
				t.Errorf("a row in %s holds %q", table, text)
			}
		}
	}
}

func TestTheResetLinkIsSentNotQueued(t *testing.T) {
	parallel(t)

	box := &mailbox{}
	client := newApp(t, passwords(passwordAction{}), queuedToTheDatabase(box)...)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()

	sent := box.to("taylor@example.test")
	if len(sent) != 1 || sent[0].Subject != "Reset your password" {
		t.Fatalf("the address was sent %v, want its reset link", sent)
	}
	match := resetLinkShape.FindStringSubmatch(resetLinkIn(sent[0], appURL(client)))
	if match == nil {
		t.Fatalf("the email has no reset link: %q", sent[0].Text)
	}
	assertNoJobHolds(t, client, match[1])
	if count, err := db.Table("jobs").Count(client.Context()); err != nil || count != 0 {
		t.Errorf("%d jobs were queued (%v), want none", count, err)
	}
}

func TestTheVerificationLinksAreSentNotQueued(t *testing.T) {
	parallel(t)

	box := &mailbox{}
	client := newApp(t, registering(registrar{}, revealing), queuedToTheDatabase(box)...)
	b := browser(client, "Browser 1")

	// Registering, then asking for another.
	b.PostJSON("/register", registration("ada@example.test")).AssertOK()
	b.PostJSON("/email/verification-notification", map[string]any{}).AssertOK()

	sent := box.to("ada@example.test")
	if len(sent) != 2 {
		t.Fatalf("the address was sent %d emails, want both links", len(sent))
	}
	for _, email := range sent {
		link := verificationLinkIn(email, appURL(client))
		if link == "" {
			t.Fatalf("the email has no verification link: %q", email.Text)
		}
		assertNoJobHolds(t, client, link[strings.Index(link, "signature="):])
	}
	if count, err := db.Table("jobs").Count(client.Context()); err != nil || count != 0 {
		t.Errorf("%d jobs were queued (%v), want none", count, err)
	}
}

func TestTheNoteToATakenAddressIsSentNotQueued(t *testing.T) {
	parallel(t)

	box := &mailbox{}
	client := newApp(t, registering(registrar{}), queuedToTheDatabase(box)...)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()

	if sent := box.to("taylor@example.test"); len(sent) != 1 || sent[0].Subject != "You already have an account" {
		t.Errorf("the address was sent %v, want the note", sent)
	}
	if count, err := db.Table("jobs").Count(client.Context()); err != nil || count != 0 {
		t.Errorf("%d jobs were queued (%v), want none", count, err)
	}
}

func TestAnAccountEmailTheMailerRefusesIsReportedAndAnsweredTheSame(t *testing.T) {
	var reported []error
	box := &mailbox{refused: errors.New("the mail server is down")}
	options := append(queuedToTheDatabase(box), reportsInto(&reported))
	k := passwords(passwordAction{}, revealing, func(cfg *keyring.Config) {
		cfg.Features.Registration = true
		cfg.Features.EmailVerification = true
	}).CreateUsersWith(registrar{})
	client := newApp(t, k, options...)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK().
		AssertJSONPath("status", "reset-link-sent")
	b.PostJSON("/register", registration("ada@example.test")).AssertOK()
	b.PostJSON("/email/verification-notification", map[string]any{}).AssertOK().
		AssertJSONPath("status", "verification-link-sent")

	failures := 0
	for _, err := range reported {
		if strings.Contains(err.Error(), "the mail server is down") {
			failures++
		}
	}
	if failures != 3 {
		t.Errorf("%d failures were reported, want the reset link's and both verification links': %v", failures, reported)
	}
	for _, table := range []string{"jobs", "failed_jobs"} {
		if count, err := db.Table(table).Count(client.Context()); err != nil || count != 0 {
			t.Errorf("%s has %d rows (%v), want none", table, count, err)
		}
	}
}
