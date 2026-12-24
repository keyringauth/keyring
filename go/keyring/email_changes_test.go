package keyring_test

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"
	"go.laravel.com/validation"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// Changing the address (/user/email and the links it mails), through a
// validator like the PHP package's ValidateEmailChange stub.

// emailAction is the tests' validator: the address normalised, refused
// when it has no @.
type emailAction struct{}

func (emailAction) Validate(r *web.Request, _ *user) (string, error) {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return "", err
	}
	email, _ := input["email"].(string)
	if !strings.Contains(email, "@") {
		return "", &web.InputError{Fields: validation.Errors{{Field: "email", Messages: []string{"The email field must be a valid email address."}}}}
	}

	return strings.ToLower(strings.TrimSpace(email)), nil
}

// emailChanges is Keyring with email changes on, password resets and
// changes too.
func emailChanges(configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return passwords(passwordAction{}, append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Features.EmailChanges = true
		cfg.Features.ManageAuthenticators = true
	}}, configure...)...).ValidateEmailChangesWith(emailAction{})
}

// changingEmails is an application with email changes, where the test
// clock stands still, with a route signing taylor@example.test in with the
// password and an authenticator app (?totp=).
func changingEmails(t testing.TB, k *keyring.Keyring[user], options ...laraveltest.Option) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	client := steppingUpWith(t, k, options)
	fake := mailtest.New(client)

	return client, fake
}

// changeLinkIn is the path of the link to path in the last email to the
// address with this subject.
func changeLinkIn(t testing.TB, fake *mailtest.Fake, address, subject, path string) string {
	t.Helper()

	links := changeLinksIn(t, fake, address, subject, path)
	if len(links) == 0 {
		t.Fatalf("the email %q to %s has no link to %s", subject, address, path)
	}

	return links[0]
}

// changeLinksIn are the paths of the links to path in the last email to the
// address with this subject.
func changeLinksIn(t testing.TB, fake *mailtest.Fake, address, subject, path string) []string {
	t.Helper()

	var found *mail.Email
	for _, sent := range sentTo(fake, address) {
		if sent.Subject == subject {
			found = sent
		}
	}
	if found == nil {
		t.Fatalf("no email %q went to %s", subject, address)
	}

	var links []string
	for _, word := range strings.Fields(found.Text) {
		parsed, err := url.Parse(word)
		if err == nil && parsed.Scheme != "" && strings.Contains(parsed.Path, path) {
			links = append(links, parsed.EscapedPath())
		}
	}

	return links
}

// pressLink opens an emailed link's page in the browser, and presses its
// button.
func pressLink(t testing.TB, b *laraveltest.Client, link string) *webtest.Response {
	t.Helper()

	type props struct {
		Action string `json:"action"`
		URL    string `json:"url"`
		Token  string `json:"token"`
	}
	shown := b.GetJSON(link).AssertOK().JSON[struct {
		Page  string `json:"page"`
		Props props  `json:"props"`
	}]()
	if shown.Page != "email-change" {
		t.Fatalf("the link opened %q", shown.Page)
	}

	return b.PostJSON(shown.Props.URL, map[string]any{"token": shown.Props.Token})
}

// changeRow is a keyring_pending_changes row as a test reads it.
type changeRow struct {
	ID                 string  `db:"id"`
	Type               string  `db:"authenticatable_type"`
	Owner              int64   `db:"authenticatable_id"`
	Attribute          string  `db:"attribute"`
	Value              string  `db:"value"`
	PreviousValue      *string `db:"previous_value"`
	PreviousValueHash  *string `db:"previous_value_hash"`
	ConfirmToken       string  `db:"confirm_token"`
	CurrentToken       *string `db:"current_token"`
	RevertToken        string  `db:"revert_token"`
	ConfirmedAt        *string `db:"confirmed_at"`
	CurrentConfirmedAt *string `db:"current_confirmed_at"`
	AppliedAt          *string `db:"applied_at"`
	RevertedAt         *string `db:"reverted_at"`
	CancelledAt        *string `db:"cancelled_at"`
	SignedInAt         *string `db:"signed_in_at"`
	ExpiresAt          string  `db:"expires_at"`
	RevertableUntil    *string `db:"revertable_until"`
}

// changeRows are the keyring_pending_changes rows, oldest first.
func changeRows(t testing.TB, client *laraveltest.Client) []changeRow {
	t.Helper()

	as := textCast(client.Context())
	rows, err := db.Select[changeRow](client.Context(), `select id, authenticatable_type, authenticatable_id, attribute, value,
		previous_value, previous_value_hash, confirm_token, current_token, revert_token,
		cast(confirmed_at as `+as+`) as confirmed_at, cast(current_confirmed_at as `+as+`) as current_confirmed_at,
		cast(applied_at as `+as+`) as applied_at, cast(reverted_at as `+as+`) as reverted_at,
		cast(cancelled_at as `+as+`) as cancelled_at, cast(signed_in_at as `+as+`) as signed_in_at,
		cast(expires_at as `+as+`) as expires_at, cast(revertable_until as `+as+`) as revertable_until
		from keyring_pending_changes order by id`)
	if err != nil {
		t.Fatal(err)
	}

	return rows
}

// addressOf is the user's stored address.
func addressOf(t testing.TB, client *laraveltest.Client, id int64) string {
	t.Helper()

	email, err := db.Table("users").Where("id", "=", id).Value[string](client.Context(), "email")
	if err != nil {
		t.Fatal(err)
	}

	return email
}

// askFor asks for a change to the address from a browser signed in with
// the password alone.
func askFor(t testing.TB, b *laraveltest.Client, email string) {
	t.Helper()

	b.PostJSON("/user/email", map[string]any{"email": email}).AssertOK().AssertExactJSON(map[string]any{
		"status":  "email-change-requested",
		"message": "Check your inbox to confirm the new address.",
	})
}

func TestBothAddressesConfirmAndTheChangeApplies(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	copied := copyOf(t, client, here.GetJSON("/user/sessions").Cookie(sessionCookie(client)), "Browser 1")

	askFor(t, here, "New@Example.test ")

	// Kept as the PHP package keeps it: both addresses encrypted, the
	// tokens hashed, and the old address's keyed hash beside it.
	rows := changeRows(t, client)
	if len(rows) != 1 {
		t.Fatalf("there are %d changes", len(rows))
	}
	row := rows[0]
	value, _ := crypt.DecryptString(client.Context(), row.Value)
	previous, _ := crypt.DecryptString(client.Context(), *row.PreviousValue)
	if row.Type != `App\Models\User` || row.Owner != id || row.Attribute != "email" || value != "new@example.test" || previous != "taylor@example.test" {
		t.Errorf("the change is %+v, %q from %q", row, value, previous)
	}
	if len(row.ID) != 26 || row.ID != strings.ToLower(row.ID) || len(row.ConfirmToken) != 64 || row.CurrentToken == nil || len(row.RevertToken) != 64 || row.SignedInAt == nil {
		t.Errorf("the change's ID, tokens or sign in time are off: %+v", row)
	}
	reserved, err := keyring.From[user](client.Context()).AddressReserved(client.Context(), "taylor@example.test", nil)
	if err != nil || reserved {
		t.Errorf("a change that hasn't applied reserves the address: %v, %v", reserved, err)
	}

	here.GetJSON("/user/email").AssertOK().AssertJSONPath("pending.email", "new@example.test").
		AssertJSONPath("pending.confirmed", false).AssertJSONPath("pending.needsCurrentConfirmation", true).
		AssertJSONPath("pending.expiresAt", time.Unix(date.Now(client.Context()).Unix()+24*60*60, 0).UTC().Format("2006-01-02T15:04:05+00:00"))

	// The new address gets the link to confirm it, the current one a notice
	// with a link to confirm from there too and one to undo it, sent with
	// the mailer rather than queued.
	fromNew := changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")
	notice := changeLinksIn(t, fake, "taylor@example.test", "Your email address is being changed", "/email-changes/")
	if !strings.HasSuffix(strings.Split(fromNew, "/confirm/")[0], row.ID) || len(notice) != 2 || !strings.Contains(notice[0], "/confirm/") || !strings.Contains(notice[1], "/revert/") {
		t.Fatalf("the links are %s and %v", fromNew, notice)
	}
	for _, sent := range sentTo(fake, "new@example.test") {
		if !strings.Contains(sent.Text, "This link expires 1 day from now.") {
			t.Errorf("the confirmation says %q", sent.Text)
		}
	}
	for _, sent := range sentTo(fake, "taylor@example.test") {
		if !strings.Contains(sent.Text, "Someone asked to change the email address on your account to n•••@example.test.") {
			t.Errorf("the notice says %q", sent.Text)
		}
	}

	// The page changes nothing.
	browser(client, "Mail scanner").GetJSON(fromNew).AssertOK().AssertJSONPath("props.action", "confirm").
		AssertJSONPath("props.url", "/email-changes/"+row.ID+"/confirm").AssertHeader("Referrer-Policy", "no-referrer")
	here.GetJSON("/user/email").AssertJSONPath("pending.confirmed", false)

	// The new address confirms, signed out.
	pressLink(t, browser(client, "Elsewhere"), fromNew).AssertOK().AssertExactJSON(map[string]any{
		"status":   "email-change-confirmed",
		"message":  "Thanks! The change applies once the other address confirms too.",
		"page":     "login",
		"redirect": site("/login"),
	})
	if addressOf(t, client, id) != "taylor@example.test" {
		t.Fatal("the change applied before the current address confirmed")
	}

	// Then the current one, signed in, which applies it.
	client.Travel(time.Minute)
	pressLink(t, here, notice[0]).AssertOK().AssertExactJSON(map[string]any{
		"status":   "email-changed",
		"message":  "Your email address has been changed.",
		"redirect": "/dashboard",
	})
	here.GetJSON("/user/email").AssertExactJSON(map[string]any{"pending": nil})

	// The address and its verification in one write.
	as := textCast(client.Context())
	stored, err := db.SelectOne[struct {
		Email           string  `db:"email"`
		EmailVerifiedAt *string `db:"verified"`
		UpdatedAt       *string `db:"updated"`
	}](client.Context(), "select email, cast(email_verified_at as "+as+") as verified, cast(updated_at as "+as+") as updated from users where id = ?", id)
	if err != nil {
		t.Fatal(err)
	}
	now := date.Now(client.Context()).UTC().Format("2006-01-02 15:04:05")
	if stored.Email != "new@example.test" || stored.EmailVerifiedAt == nil || !strings.HasPrefix(*stored.EmailVerifiedAt, now) || stored.UpdatedAt == nil {
		t.Errorf("the user is %+v, want the new address verified now (%s)", stored, now)
	}
	row = changeRows(t, client)[0]
	if row.ConfirmedAt == nil || row.CurrentConfirmedAt == nil || row.AppliedAt == nil || row.RevertableUntil == nil {
		t.Errorf("the applied change is %+v", row)
	}

	// This browser carries on, on a new session; the others are out.
	if !signedIn(t, here) {
		t.Fatal("the browser that confirmed was signed out")
	}
	if signedIn(t, copied) {
		t.Error("a copy of its session is still signed in")
	}
	assertSignedOut(t, elsewhere.GetJSON("/user/sessions"))
	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertUnprocessable()
	signIn(browser(client, "Browser 4"), "new@example.test", password).AssertOK()

	reasons := map[string]int{}
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil {
			reasons[*row.EndReason]++
		}
	}
	if reasons["email_changed"] != 1 {
		t.Errorf("the sessions ended for %v, want the other browser's for email_changed", reasons)
	}

	if logged := loggedOf(t, client, "email_change_requested"); len(logged) != 1 || logged[0].Severity != "info" {
		t.Errorf("the request was logged as %+v", logged)
	}
	if logged := loggedOf(t, client, "email_changed"); len(logged) != 1 || logged[0].Severity != "notice" {
		t.Errorf("the change was logged as %+v", logged)
	}

	// Both addresses are told, through the queue.
	for _, address := range []string{"new@example.test", "taylor@example.test"} {
		queued := queuedTo(fake, address)
		if len(queued) != 1 || queued[0].Subject != "Your email address was changed" {
			t.Errorf("%s was queued %v", address, queued)
		}
	}
}

func TestASessionThatProvedAnEstablishedSecondFactorStillAsksTheCurrentAddress(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)

	askFor(t, here, "new@example.test")

	here.GetJSON("/user/email").AssertJSONPath("pending.needsCurrentConfirmation", true)
	if rows := changeRows(t, client); rows[0].CurrentToken == nil {
		t.Error("the change waived confirmation from the current address without a signature")
	}
	if links := changeLinksIn(t, fake, "taylor@example.test", "Your email address is being changed", "/email-changes/"); len(links) != 2 {
		t.Errorf("the current address was sent %v, want confirm and revert links", links)
	}

	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).
		AssertOK().AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).
		AssertOK().AssertJSONPath("status", "email-changed")
	if addressOf(t, client, id) != "new@example.test" {
		t.Error("the change didn't apply")
	}
}

func TestASecondFactorAddedSinceItWasEstablishedStillAsksTheCurrentAddress(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, id, 1)
	here := browser(client, "Browser 1")
	here.PostJSON("/sign-in-at-aal2?totp="+app, map[string]any{}).AssertNoContent()

	askFor(t, here, "new@example.test")

	here.GetJSON("/user/email").AssertJSONPath("pending.needsCurrentConfirmation", true)
}

func TestTheOldAddressUndoesTheChangeAndSignsOutEverywhere(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges(func(cfg *keyring.Config) {
		cfg.Devices.Locator = mustFakeLocator(t)(keyring.NewFakeLocator(keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}}))
	}))
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).AssertJSONPath("status", "email-changed")
	revert := changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/revert/")

	// Whoever had the account added an app since, and asked for another
	// change.
	client.Travel(time.Minute)
	added := addTotp(t, client, id, 0)
	askFor(t, here, "later@example.test")
	later := changeLinkIn(t, fake, "later@example.test", "Confirm your new email address", "/email-changes/")

	browser(client, "Mail scanner").GetJSON(revert).AssertOK().AssertJSONPath("props.action", "revert")
	pressLink(t, browser(client, "Owner"), revert).AssertOK().AssertExactJSON(map[string]any{
		"status":   "email-change-reverted",
		"message":  "Your old email address is back and every session was signed out. Please reset your password.",
		"page":     "forgot-password",
		"redirect": site("/forgot-password"),
	})

	if addressOf(t, client, id) != "taylor@example.test" {
		t.Errorf("the address is %s", addressOf(t, client, id))
	}
	assertSignedOut(t, here.GetJSON("/user/sessions"))
	left, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).OrderBy("id").Pluck[string](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}
	for _, kept := range left {
		if kept == added {
			t.Error("the app added after the change is still there")
		}
	}
	if len(left) != 1 {
		t.Errorf("the account has %v, want the app it had before", left)
	}

	// The later change's link no longer moves the address.
	pressLink(t, browser(client, "Later"), later).AssertJSONPath("status", "email-change-invalid")
	if addressOf(t, client, id) != "taylor@example.test" {
		t.Error("a later change moved the address after the undo")
	}

	if logged := loggedOf(t, client, "email_change_reverted"); len(logged) != 1 || logged[0].Severity != "warning" {
		t.Errorf("the undo was logged as %+v", logged)
	}
	if removed := loggedOf(t, client, "authenticator_removed"); len(removed) != 1 {
		t.Errorf("the removals were logged as %+v", removed)
	}
	reasons := map[string]int{}
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil {
			reasons[*row.EndReason]++
		}
	}
	if reasons["email_change_undone"] == 0 {
		t.Errorf("the sessions ended for %v, want email_change_undone", reasons)
	}

	// Both addresses hear of it, the new one without the owner's device or
	// where the owner was.
	for _, address := range []string{"taylor@example.test", "new@example.test"} {
		var told *mail.Email
		for _, queued := range queuedTo(fake, address) {
			if queued.Subject == "Your email address change was undone" {
				told = queued
			}
		}
		if told == nil {
			t.Fatalf("%s wasn't told", address)
		}
		if address == "new@example.test" && (strings.Contains(told.Text, "Device:") || strings.Contains(told.Text, "Location")) {
			t.Errorf("the new address was told the owner's device or place: %q", told.Text)
		}
		if address == "taylor@example.test" && !strings.Contains(told.Text, "Location: near Leeds, United Kingdom") {
			t.Errorf("the owner wasn't told where it was undone from: %q", told.Text)
		}
	}

	// The link works once.
	pressLink(t, browser(client, "Again"), revert).AssertJSONPath("status", "email-change-invalid").AssertJSONPath("page", "login")
	if refused := loggedOf(t, client, "link_refused"); len(refused) == 0 || !strings.Contains(metaOf(refused[len(refused)-1]), `"reason":"ended"`) {
		t.Errorf("the used link was logged as %+v", refused)
	}
}

func TestUndoingTakesRecoveryCodesWithTheLastFactorTheyRecover(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	askFor(t, here, "new@example.test")
	revert := changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/revert/")

	// Added since the session signed in: the only factor, and its codes.
	client.Travel(time.Minute)
	addTotp(t, client, id, 0)
	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id": "01jcodes000000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "recovery", "name": "Recovery codes", "secret": "encrypted", "confirmed_at": now, "created_at": now.AddDate(-1, 0, 0), "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	pressLink(t, browser(client, "Owner"), revert).AssertJSONPath("status", "email-change-reverted")

	count, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Count(client.Context())
	if err != nil || count != 0 {
		t.Errorf("the account has %d sign-in methods left, want none: %v", count, err)
	}
}

func TestTheOldAddressStaysReservedWhileTheChangeCanBeUndone(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, registering(registrar{}, func(cfg *keyring.Config) {
		cfg.Features.EmailChanges = true
	}).ValidateEmailChangesWith(emailAction{}))
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).AssertJSONPath("status", "email-changed")
	k := keyring.From[user](client.Context())

	// Lookalikes a collation would take for it too, but not for its owner.
	for _, address := range []string{"taylor@example.test", "TÀYLOR@example.test"} {
		if reserved, err := k.AddressReserved(client.Context(), address, nil); err != nil || !reserved {
			t.Errorf("%s isn't reserved: %v", address, err)
		}
	}
	owner, err := auth.ModelUsers[user]{}.Find(client.Context(), itoa(id))
	if err != nil {
		t.Fatal(err)
	}
	if reserved, _ := k.AddressReserved(client.Context(), "taylor@example.test", owner); reserved {
		t.Error("the address is reserved from its own owner")
	}

	// Registration takes it as taken, and mails the address the account
	// had, without a verification link.
	browser(client, "Stranger").PostJSON("/register", map[string]any{"name": "Ada", "email": "taylor@example.test", "password": fresh, "password_confirmation": fresh}).
		AssertOK().AssertJSONPath("status", "registration-received")
	told := sentTo(fake, "taylor@example.test")
	if last := told[len(told)-1]; last.Subject != "You already have an account" || strings.Contains(last.Text, "/email/verify/") {
		t.Errorf("the address was sent %q: %q", last.Subject, last.Text)
	}
	if exists, _ := db.Table("users").Where("email", "=", "taylor@example.test").Exists(client.Context()); exists {
		t.Error("someone registered the reserved address")
	}

	// Another account can't take it either.
	other := createUser(t, client, "other@example.test")
	someone, err := auth.ModelUsers[user]{}.Find(client.Context(), itoa(other))
	if err != nil {
		t.Fatal(err)
	}
	var reservedErr *keyring.ReservedAddressError
	if err := k.GuardChanges(client.Context(), someone, db.Values{"name": "Other"}); err != nil {
		t.Errorf("a change that leaves the address alone was refused: %v", err)
	}
	if err := k.GuardChanges(keyring.ChangingProtectedForTest(client.Context()), someone, db.Values{"email": "taylor@example.test"}); !errors.As(err, &reservedErr) {
		t.Errorf("taking the reserved address was %v, want a ReservedAddressError", err)
	}

	// Once the change can't be undone, it's free.
	client.Travel(7*24*time.Hour + time.Second)
	if reserved, _ := k.AddressReserved(client.Context(), "taylor@example.test", nil); reserved {
		t.Error("the address is still reserved once the undo ran out")
	}
}

func TestATakenAddressIsAskedForTheSameAndItsOwnerIsTold(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	createUser(t, client, "owner@example.test")
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	askFor(t, here, "owner@example.test")

	here.GetJSON("/user/email").AssertJSONPath("pending.email", "owner@example.test")
	sent := sentTo(fake, "owner@example.test")
	if len(sent) != 1 || sent[0].Subject != "Someone tried to use your email address" || strings.Contains(sent[0].Text, "/email-changes/") {
		t.Errorf("the owner was sent %v", sent)
	}
	changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/revert/")
}

func TestAChangeIsCancelledWhenTheNewAddressWasTakenMeanwhile(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	createUser(t, client, "new@example.test")

	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).AssertJSONPath("status", "email-change-invalid")

	if addressOf(t, client, id) != "taylor@example.test" || changeRows(t, client)[0].CancelledAt == nil {
		t.Error("a change to a taken address applied, or wasn't cancelled")
	}
}

func TestAChangeIsCancelledWhenTheAddressMovedSinceItWasAsked(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email": "moved@example.test"}); err != nil {
		t.Fatal(err)
	}

	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).AssertJSONPath("status", "email-change-invalid")

	if addressOf(t, client, id) != "moved@example.test" {
		t.Error("the change applied over an address it wasn't asked from")
	}
}

func TestAWrongTokenDoesNothingAndAChangeNobodyHasIsA404(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	askFor(t, here, "new@example.test")
	link := changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")
	path := link[:strings.LastIndex(link, "/")]

	browser(client, "Elsewhere").PostJSON(path, map[string]any{"token": "not-the-token"}).AssertOK().
		AssertJSONPath("status", "email-change-invalid").AssertJSONPath("page", "login")
	refused := loggedOf(t, client, "link_refused")
	if len(refused) != 1 || refused[0].AuthenticatableID == nil || *refused[0].AuthenticatableID != id || metaOf(refused[0]) != `{"link":"email_change_confirm","reason":"token"}` {
		t.Errorf("the wrong token was logged as %+v", refused)
	}

	nobody := browser(client, "Nobody")
	nobody.PostJSON("/email-changes/01jbzzzzzzzzzzzzzzzzzzzzzz/confirm", map[string]any{"token": "x"}).AssertNotFound()
	nobody.PostJSON("/email-changes/01jbzzzzzzzzzzzzzzzzzzzzzz/revert", map[string]any{"token": "x"}).AssertNotFound()
	nobody.GetJSON("/email-changes/01jbzzzzzzzzzzzzzzzzzzzzzz/confirm/x").AssertNotFound()
	unknown := loggedOf(t, client, "link_refused")
	if len(unknown) != 3 || metaOf(unknown[1]) != `{"link":"email_change_confirm","reason":"unknown"}` || metaOf(unknown[2]) != `{"link":"email_change_revert","reason":"unknown"}` {
		t.Errorf("the made-up links were logged as %+v", unknown)
	}

	pressLink(t, browser(client, "Elsewhere"), link).AssertJSONPath("status", "email-change-confirmed")
}

func TestCancellingOrChangingThePasswordOrSigningOutEverywhereEndsTheChange(t *testing.T) {
	parallel(t)

	for name, end := range map[string]func(here *laraveltest.Client){
		"cancelled": func(here *laraveltest.Client) {
			here.DeleteJSON("/user/email").AssertOK().AssertExactJSON(map[string]any{"status": "email-change-cancelled", "message": "The email change was cancelled."})
		},
		"a new password": func(here *laraveltest.Client) {
			here.PutJSON("/user/password", changing(password, fresh)).AssertOK()
		},
		"a new password keeping the others": func(here *laraveltest.Client) {
			form := changing(password, fresh)
			form["sign_out_others"] = false
			here.PutJSON("/user/password", form).AssertOK()
		},
		"signed out everywhere else": func(here *laraveltest.Client) {
			here.DeleteJSON("/user/sessions").AssertOK()
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, fake := changingEmails(t, emailChanges())
			createUser(t, client, "taylor@example.test")
			here := signedInBrowser(t, client, "Browser 1")
			askFor(t, here, "new@example.test")

			end(here)

			here.GetJSON("/user/email").AssertExactJSON(map[string]any{"pending": nil})
			pressLink(t, browser(client, "Elsewhere"), changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).
				AssertJSONPath("status", "email-change-invalid")
			// The undo still works until the change would have expired.
			if row := changeRows(t, client)[0]; row.RevertableUntil == nil || *row.RevertableUntil != row.ExpiresAt {
				t.Errorf("the cancelled change is %+v", row)
			}
		})
	}
}

func TestAPasswordResetEndsTheChange(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	askFor(t, here, "new@example.test")

	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Owner").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()
	_ = fake

	if changeRows(t, client)[0].CancelledAt == nil {
		t.Error("the change still waits after a reset")
	}
}

func TestAskingNeedsAVerifiedAddressAndAValidOne(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges(func(cfg *keyring.Config) { cfg.Features.EmailVerification = true }))
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	here.PostJSON("/user/email", map[string]any{"email": "not an address"}).AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"The email field must be a valid email address."})

	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"email_verified_at": nil}); err != nil {
		t.Fatal(err)
	}
	here.PostJSON("/user/email", map[string]any{"email": "new@example.test"}).AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"Please verify your email address before changing it."})
	if len(changeRows(t, client)) != 0 || len(fake.Emails()) != 0 {
		t.Error("an unverified address asked for a change")
	}
}

func TestAskingForTheAddressTheUserHasDoesNothing(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	askFor(t, here, " Taylor@Example.test")

	if len(changeRows(t, client)) != 0 || len(fake.Emails()) != 0 || len(loggedOf(t, client, "email_change_requested")) != 0 {
		t.Error("a change to the same address was saved")
	}
}

func TestAnAccountIsMailedForFiveChangesAnHour(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges(func(cfg *keyring.Config) { cfg.Limits.Forms = 100 }))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	for asked := range 5 {
		askFor(t, here, "new"+itoa(int64(asked))+"@example.test")
	}

	refused := here.PostJSON("/user/email", map[string]any{"email": "sixth@example.test"})
	refused.AssertStatus(429).AssertJSONPath("errors.email", []any{"Too many login attempts. Please try again in 3600 seconds."})
}

func TestTheNewAddressIsMailedFiveTimesAnHourWhoeverAsks(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	for account := range 6 {
		createUser(t, client, "user"+itoa(int64(account))+"@example.test")
		b := browser(client, "Browser "+itoa(int64(account)))
		signIn(b, "user"+itoa(int64(account))+"@example.test", password).AssertOK()
		askFor(t, b, "target@example.test")
	}

	if sent := sentTo(fake, "target@example.test"); len(sent) != 5 {
		t.Errorf("the new address was mailed %d times", len(sent))
	}
}

func TestAskingNeedsARecentVerificationAndASignedInUser(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges())
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	client.Travel(16 * time.Minute)
	here.PostJSON("/user/email", map[string]any{"email": "new@example.test"}).AssertStatus(423)

	guest := browser(client, "Guest")
	guest.PostJSON("/user/email", map[string]any{"email": "new@example.test"}).AssertUnauthorized()
	guest.GetJSON("/user/email").AssertUnauthorized()
	guest.DeleteJSON("/user/email").AssertUnauthorized()
}

func TestWithSignOutOthersOffTheOtherSessionsStay(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges(func(cfg *keyring.Config) { cfg.EmailChanges.SignOutOthers = false }))
	id := createUser(t, client, "taylor@example.test")
	elsewhere := signedInBrowser(t, client, "Browser 2")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")

	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).AssertJSONPath("status", "email-changed")

	if !signedIn(t, elsewhere) || !signedIn(t, here) {
		t.Error("a browser was signed out")
	}
}

func TestAConfirmFromAnotherAccountsBrowserLeavesItAlone(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")
	createUser(t, client, "other@example.test")
	other := browser(client, "Other")
	signIn(other, "other@example.test", password).AssertOK()
	before := other.GetJSON("/user/sessions").Cookie(sessionCookie(client))

	pressLink(t, other, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, other, changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).AssertJSONPath("status", "email-changed")

	if !signedIn(t, other) || other.GetJSON("/user/sessions").Cookie(sessionCookie(client)) != nil && before == nil {
		t.Error("the other account's browser was signed out")
	}
	assertSignedOut(t, here.GetJSON("/user/sessions"))
}

func TestRegisterRefusesEmailChangesItCantRun(t *testing.T) {
	parallel(t)

	for name, k := range map[string]*keyring.Keyring[user]{
		"no validator": quick(func(cfg *keyring.Config) { cfg.Features.EmailChanges = true }),
		"no notice": quick(func(cfg *keyring.Config) {
			cfg.Features.EmailChanges = true
			cfg.Notifications.Off = []string{"email_change_notice"}
		}).ValidateEmailChangesWith(emailAction{}),
		"links that never work": quick(func(cfg *keyring.Config) {
			cfg.Features.EmailChanges = true
			cfg.EmailChanges.ConfirmableFor = 0
		}).ValidateEmailChangesWith(emailAction{}),
	} {
		t.Run(name, func(t *testing.T) {
			if err := registerError(t, k); err == nil {
				t.Error("Register took it")
			}
		})
	}
}

func TestProtectedAttributesOnlyChangeInKeyringsFlows(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges(func(cfg *keyring.Config) { cfg.Protected = []string{"phone"} }))
	id := createUser(t, client, "taylor@example.test")
	k := keyring.From[user](client.Context())
	taylor, err := auth.ModelUsers[user]{}.Find(client.Context(), itoa(id))
	if err != nil {
		t.Fatal(err)
	}

	if got := k.ProtectedAttributes(); strings.Join(got, ",") != "password,email,phone" {
		t.Errorf("the protected attributes are %v", got)
	}

	var protectedErr *keyring.ProtectedAttributeError
	if err := k.GuardChanges(client.Context(), taylor, db.Values{"name": "Ada", "email": "ada@example.test", "password": "x"}); !errors.As(err, &protectedErr) || strings.Join(protectedErr.Attributes, ",") != "password,email" {
		t.Errorf("a change outside a flow was %v", err)
	}
	if err := k.GuardChanges(client.Context(), taylor, db.Values{"name": "Ada"}); err != nil {
		t.Errorf("a change to nothing protected was refused: %v", err)
	}

	// A password action may change the password and nothing else.
	if err := k.GuardChanges(keyring.ChangingProtectedForTest(client.Context(), "password"), taylor, db.Values{"password": "x"}); err != nil {
		t.Errorf("the password flow was refused the password: %v", err)
	}
	if err := k.GuardChanges(keyring.ChangingProtectedForTest(client.Context(), "password"), taylor, db.Values{"phone": "x"}); !errors.As(err, &protectedErr) {
		t.Errorf("the password flow was let change the phone: %v", err)
	}

	// Bypassed, and logged first.
	ran := false
	err = k.WithoutProtection(client.Context(), "support fixed a typo", func(ctx context.Context) error {
		ran = true

		return k.GuardChanges(ctx, taylor, db.Values{"email": "ada@example.test", "phone": "x"})
	})
	if err != nil || !ran {
		t.Errorf("the bypass was %v, ran %v", err, ran)
	}
	if logged := loggedOf(t, client, "protection_bypassed"); len(logged) != 1 || logged[0].Severity != "warning" || metaOf(logged[0]) != `{"reason":"support fixed a typo"}` {
		t.Errorf("the bypass was logged as %+v", logged)
	}
}

func TestABypassThatCantBeLoggedDoesntHappen(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges(), withDDL)
	k := keyring.From[user](client.Context())
	if _, err := db.Exec(client.Context(), "drop table keyring_events"); err != nil {
		t.Fatal(err)
	}

	ran := false
	err := k.WithoutProtection(client.Context(), "", func(context.Context) error {
		ran = true

		return nil
	})
	if err == nil || ran {
		t.Errorf("a bypass that couldn't be logged ran (%v), with %v", ran, err)
	}
}

func TestThePasswordActionRunsInAFlowThatMayChangeThePasswordAlone(t *testing.T) {
	parallel(t)

	var refused []error
	action := passwordAction{before: func(ctx context.Context) {
		k := keyring.From[user](ctx)
		refused = append(refused,
			k.GuardChanges(ctx, nil, db.Values{"password": "x"}),
			k.GuardChanges(ctx, nil, db.Values{"email": "x@example.test"}))
	}}
	client, _ := changingEmails(t, passwords(action, func(cfg *keyring.Config) { cfg.Features.EmailChanges = true }).ValidateEmailChangesWith(emailAction{}))
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	here.PutJSON("/user/password", changing(password, fresh)).AssertOK()

	if len(refused) != 2 || refused[0] != nil || refused[1] == nil {
		t.Errorf("the action's changes were %v, want the password let through and the address refused", refused)
	}
}
