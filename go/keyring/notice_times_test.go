package keyring_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.laravel.com/mail"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

// A security email's "When" line is the moment in the timezone the notice
// was made in, UTC, or one the application picks for each user, written as
// the PHP package's SecurityNotice::whenFor() writes it in English. Laravel
// for Go has no locale, so the line is always English.

// theMoment is the moment the PHP package's SecurityNoticeTimesTest uses.
var theMoment = time.Date(2026, time.December, 3, 19, 41, 0, 0, time.UTC)

func TestTheTimeIsShownAsItAlwaysWasInUTC(t *testing.T) {
	parallel(t)

	notice := keyring.SecurityNotice{Type: "password_changed", When: "Thu, Dec 3, 2026 7:41 PM", At: theMoment}

	if got := notice.WhenShown(); got != "Thu, Dec 3, 2026 7:41 PM" || got != notice.When {
		t.Errorf("WhenShown() is %q, want When, %q", got, notice.When)
	}
	if text := notice.Build().Text; !strings.Contains(text, "When: Thu, Dec 3, 2026 7:41 PM") {
		t.Errorf("the email is %q", text)
	}
}

func TestTheTimeIsWrittenAsCarbonsLlllInEnglish(t *testing.T) {
	parallel(t)

	// What the PHP package's whenFor() gives for an "en" app, Carbon's
	// isoFormat('llll'), for the same moment in each timezone.
	for _, c := range []struct {
		at       time.Time
		timezone string
		shown    string
	}{
		{theMoment, "UTC", "Thu, Dec 3, 2026 7:41 PM"},
		{theMoment, "Europe/Amsterdam", "Thu, Dec 3, 2026 8:41 PM"},
		{theMoment, "America/New_York", "Thu, Dec 3, 2026 2:41 PM"},
		{theMoment, "Asia/Kolkata", "Fri, Dec 4, 2026 1:11 AM"},
		{theMoment, "Pacific/Chatham", "Fri, Dec 4, 2026 9:26 AM"},
		{time.Date(2026, time.January, 5, 0, 5, 0, 0, time.UTC), "UTC", "Mon, Jan 5, 2026 12:05 AM"},
		{time.Date(2026, time.July, 15, 12, 0, 0, 0, time.UTC), "UTC", "Wed, Jul 15, 2026 12:00 PM"},
	} {
		location, err := time.LoadLocation(c.timezone)
		if err != nil {
			t.Fatal(err)
		}

		if got := (keyring.SecurityNotice{At: c.at, Timezone: location}).WhenShown(); got != c.shown {
			t.Errorf("%s in %s is %q, want %q", c.at, c.timezone, got, c.shown)
		}
	}
}

func TestEachUserSeesTheTimeInTheTimezoneTheApplicationGivesThemAndABareAddressInUTC(t *testing.T) {
	parallel(t)

	var asked []string
	k := emailChanges().TimezoneUsing(func(_ context.Context, u *user) string {
		asked = append(asked, u.Email)

		return "America/New_York"
	})
	client, fake := changingEmails(t, k)
	client.TravelTo(theMoment)
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")

	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).
		AssertOK().AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).
		AssertOK().AssertJSONPath("status", "email-changed")

	// Asked as the notice is queued, so the queued email already has it,
	// whatever the worker's timezone.
	if sent := queuedTo(fake, "new@example.test"); len(sent) != 1 || !strings.Contains(sent[0].Text, "When: Thu, Dec 3, 2026 2:41 PM") {
		t.Errorf("the user was sent %v, want the time in New York", sent)
	}
	// A copy to the address the account no longer has isn't for a user.
	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || !strings.Contains(sent[0].Text, "When: Thu, Dec 3, 2026 7:41 PM") {
		t.Errorf("the old address was sent %v, want the time in UTC", sent)
	}
	if len(asked) != 1 || asked[0] != "new@example.test" {
		t.Errorf("TimezoneUsing was asked for %v, want the user alone", asked)
	}
}

func TestTheApplicationsOwnEmailIsGivenTheUsersTimezone(t *testing.T) {
	parallel(t)

	var given keyring.SecurityNotice
	k := quick(withDevices, func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return mail.Message{Subject: "Was this you?", Text: notice.WhenShown()}
		}
	}).TimezoneUsing(func(context.Context, *user) string { return "Europe/Amsterdam" })
	client := newApp(t, k)
	client.TravelTo(theMoment).FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	if given.Timezone == nil || given.Timezone.String() != "Europe/Amsterdam" || given.When != "Thu, Dec 3, 2026 7:41 PM" {
		t.Errorf("the application was given %+v", given)
	}
	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].Text != "Thu, Dec 3, 2026 8:41 PM" {
		t.Errorf("the user was sent %v", sent)
	}
}

func TestATimezoneThatIsntOneIsReportedAndTheEmailStillGoesInUTC(t *testing.T) {
	parallel(t)

	for _, timezone := range []string{"Mars/Olympus_Mons", "Local"} {
		t.Run(timezone, func(t *testing.T) {
			client := newApp(t, quick(withDevices).TimezoneUsing(func(context.Context, *user) string { return timezone }))
			client.TravelTo(theMoment).FreezeSecond()
			fake := mailtest.New(client)
			createUser(t, client, "taylor@example.test")

			signedInBrowser(t, client, firefox)

			if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || !strings.Contains(sent[0].Text, "When: Thu, Dec 3, 2026 7:41 PM") {
				t.Errorf("the user was sent %v, want the time in UTC", sent)
			}
			client.AssertReported(keyring.ErrUnknownTimezoneForTest)
		})
	}
}

func TestATimezoneCallbackThatPanicsIsReportedAndTheEmailStillGoesInUTC(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices).TimezoneUsing(func(context.Context, *user) string { panic("no column") }))
	client.TravelTo(theMoment).FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || !strings.Contains(sent[0].Text, "When: Thu, Dec 3, 2026 7:41 PM") {
		t.Errorf("the user was sent %v, want the time in UTC", sent)
	}
	client.AssertReported(keyring.ErrNoticePanickedForTest)
}

func TestABlankTimezoneSuchAsAnEmptyColumnIsNone(t *testing.T) {
	parallel(t)

	for name, blank := range map[string]string{"empty": "", "spaces": "  "} {
		t.Run(name, func(t *testing.T) {
			client := newApp(t, quick(withDevices).TimezoneUsing(func(context.Context, *user) string { return blank }))
			client.TravelTo(theMoment).FreezeSecond()
			fake := mailtest.New(client)
			createUser(t, client, "taylor@example.test")

			signedInBrowser(t, client, firefox)

			if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || !strings.Contains(sent[0].Text, "When: Thu, Dec 3, 2026 7:41 PM") {
				t.Errorf("the user was sent %v, want the time in UTC", sent)
			}
			client.AssertNothingReported()
		})
	}
}

func TestANoticeWithNoMomentShowsTheTextItWasGiven(t *testing.T) {
	parallel(t)

	if got := (keyring.SecurityNotice{Type: "new_device", When: "Monday"}).WhenShown(); got != "Monday" {
		t.Errorf("WhenShown() is %q", got)
	}
}

func TestTheEmailsKeyringSendsShowTheMomentOfTheEvent(t *testing.T) {
	parallel(t)

	var given keyring.SecurityNotice
	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return notice
		}
	}))
	client.TravelTo(theMoment).FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	if !given.At.Equal(theMoment) || given.WhenShown() != "Thu, Dec 3, 2026 7:41 PM" || given.WhenShown() != given.When {
		t.Errorf("the notice is %+v, shown as %q", given, given.WhenShown())
	}
	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || !strings.Contains(sent[0].Text, "When: Thu, Dec 3, 2026 7:41 PM") {
		t.Errorf("the user was sent %v", sent)
	}
}
