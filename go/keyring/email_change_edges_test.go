package keyring_test

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/webtest"
)

// The edges of an email change's links: which address confirms first, and
// links pressed late, twice, or against the wrong change.

// linkParts are an emailed link's change, action and token.
func linkParts(t testing.TB, link string) (change, action, token string) {
	t.Helper()

	parts := strings.Split(strings.TrimPrefix(link, "/"), "/")
	if len(parts) != 4 || parts[0] != "email-changes" {
		t.Fatalf("%s isn't a change's link", link)
	}

	return parts[1], parts[2], parts[3]
}

// postToken posts a token to a change's action, as its page's button does.
func postToken(b *laraveltest.Client, change, action, token string) *webtest.Response {
	return b.PostJSON("/email-changes/"+change+"/"+action, map[string]any{"token": token})
}

// confirmFromNew is the link to confirm the change to the new address.
func confirmFromNew(t testing.TB, fake *mailtest.Fake, address string) string {
	t.Helper()

	return changeLinkIn(t, fake, address, "Confirm your new email address", "/email-changes/")
}

// revertFromOld is the link to undo the change, the last sent to the old
// address.
func revertFromOld(t testing.TB, fake *mailtest.Fake, address string) string {
	t.Helper()

	return changeLinkIn(t, fake, address, "Your email address is being changed", "/revert/")
}

func TestTheCurrentAddressMayConfirmFirst(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	askFor(t, here, "new@example.test")
	notice := changeLinksIn(t, fake, "taylor@example.test", "Your email address is being changed", "/email-changes/")
	if len(notice) != 2 || !strings.Contains(notice[0], "/confirm/") {
		t.Fatalf("the current address was sent %v", notice)
	}

	pressLink(t, browser(client, "Owner"), notice[0]).AssertOK().AssertJSONPath("status", "email-change-confirmed")
	if addressOf(t, client, id) != "taylor@example.test" {
		t.Fatal("the change applied before the new address confirmed")
	}

	pressLink(t, browser(client, "Elsewhere"), confirmFromNew(t, fake, "new@example.test")).
		AssertOK().AssertJSONPath("status", "email-changed")
	if addressOf(t, client, id) != "new@example.test" {
		t.Error("the change didn't apply once both addresses confirmed")
	}
}

func TestACancelledChangeThatNeverAppliedCanStillBeUndone(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	askFor(t, here, "new@example.test")
	here.DeleteJSON("/user/email").AssertOK()

	// Whoever asked added a sign-in method meanwhile.
	client.Travel(time.Minute)
	addTotp(t, client, id, 0)

	pressLink(t, browser(client, "Owner"), revertFromOld(t, fake, "taylor@example.test")).AssertOK().
		AssertJSONPath("status", "email-change-reverted")

	if addressOf(t, client, id) != "taylor@example.test" {
		t.Errorf("the address is %s", addressOf(t, client, id))
	}
	assertSignedOut(t, here.GetJSON("/user/sessions"))
	if count, _ := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Count(client.Context()); count != 0 {
		t.Errorf("the account kept %d sign-in methods added since", count)
	}
	if row := changeRows(t, client)[0]; row.RevertedAt == nil || row.AppliedAt != nil {
		t.Errorf("the change is %+v, want undone and never applied", row)
	}
}

func TestUndoingTheFirstOfTwoChangesPutsTheFirstAddressBackAndEndsTheSecond(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)

	// A to B.
	askFor(t, here, "b@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, confirmFromNew(t, fake, "b@example.test")).AssertJSONPath("status", "email-changed")
	fromA := revertFromOld(t, fake, "taylor@example.test")

	// B to C.
	client.Travel(time.Minute)
	askFor(t, here, "c@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "b@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, confirmFromNew(t, fake, "c@example.test")).AssertJSONPath("status", "email-changed")
	fromB := revertFromOld(t, fake, "b@example.test")
	if addressOf(t, client, id) != "c@example.test" {
		t.Fatalf("the address is %s", addressOf(t, client, id))
	}

	pressLink(t, browser(client, "Owner"), fromA).AssertJSONPath("status", "email-change-reverted")
	if addressOf(t, client, id) != "taylor@example.test" {
		t.Fatalf("undoing the first change left %s", addressOf(t, client, id))
	}

	// C's change is over: B's undo can't move the address again.
	pressLink(t, browser(client, "Whoever"), fromB).AssertJSONPath("status", "email-change-invalid")
	if addressOf(t, client, id) != "taylor@example.test" {
		t.Errorf("the second change's undo moved the address to %s", addressOf(t, client, id))
	}
	rows := changeRows(t, client)
	if len(rows) != 2 || rows[0].RevertedAt == nil || rows[1].CancelledAt == nil || rows[1].RevertedAt != nil {
		t.Errorf("the changes are %+v, want the first undone and the second closed", rows)
	}
	signIn(browser(client, "C"), "c@example.test", password).AssertUnprocessable()
}

func TestARevertWithoutAnAccountLeavesLaterLinksAlone(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	askFor(t, here, "first@example.test")
	revert := revertFromOld(t, fake, "taylor@example.test")
	client.Travel(time.Minute)
	askFor(t, here, "second@example.test")
	before := changeRows(t, client)
	if len(before) != 2 || before[1].CancelledAt != nil {
		t.Fatal("expected a later change waiting for confirmation")
	}

	// Remove the account without notifying Keyring, leaving its links in place.
	if _, err := db.Table("users").Where("id", "=", id).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	pressLink(t, browser(client, "Owner"), revert).AssertJSONPath("status", "email-change-invalid")
	if !reflect.DeepEqual(changeRows(t, client), before) {
		t.Error("undoing a change with no account left changed the links")
	}
}

func TestAnExpiredConfirmLinkDoesNothing(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	askFor(t, here, "new@example.test")
	link := confirmFromNew(t, fake, "new@example.test")

	client.Travel(24*time.Hour + time.Second)

	pressLink(t, browser(client, "Elsewhere"), link).AssertJSONPath("status", "email-change-invalid")
	if row := changeRows(t, client)[0]; row.ConfirmedAt != nil || addressOf(t, client, id) != "taylor@example.test" {
		t.Errorf("an expired link confirmed: %+v", row)
	}
	if refused := loggedOf(t, client, "link_refused"); len(refused) != 1 || metaOf(refused[0]) != `{"link":"email_change_confirm","reason":"ended"}` {
		t.Errorf("the expired link was logged as %+v", refused)
	}
}

func TestAChangeCantBeUndonePastItsRevertableUntil(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	here, _ := atAAL2(t, client, id)
	askFor(t, here, "new@example.test")
	pressLink(t, here, changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/confirm/")).AssertJSONPath("status", "email-change-confirmed")
	pressLink(t, here, confirmFromNew(t, fake, "new@example.test")).AssertJSONPath("status", "email-changed")
	revert := revertFromOld(t, fake, "taylor@example.test")

	client.Travel(7*24*time.Hour + time.Second)

	pressLink(t, browser(client, "Owner"), revert).AssertJSONPath("status", "email-change-invalid")
	if addressOf(t, client, id) != "new@example.test" || changeRows(t, client)[0].RevertedAt != nil {
		t.Error("the change was undone after its undo ran out")
	}
}

func TestATokenPostedAgainstAnotherChangeDoesNothing(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	taylor := createUser(t, client, "taylor@example.test")
	ada := createUser(t, client, "ada@example.test")
	askFor(t, signedInBrowser(t, client, "Taylor"), "taylor-new@example.test")
	adaBrowser := browser(client, "Ada")
	signIn(adaBrowser, "ada@example.test", password).AssertOK()
	askFor(t, adaBrowser, "ada-new@example.test")

	taylorsChange, _, confirm := linkParts(t, confirmFromNew(t, fake, "taylor-new@example.test"))
	_, _, revert := linkParts(t, revertFromOld(t, fake, "taylor@example.test"))
	adasChange, _, _ := linkParts(t, confirmFromNew(t, fake, "ada-new@example.test"))
	if taylorsChange == adasChange {
		t.Fatal("both asked for one change")
	}

	stranger := browser(client, "Stranger")
	postToken(stranger, adasChange, "confirm", confirm).AssertJSONPath("status", "email-change-invalid")
	postToken(stranger, adasChange, "revert", revert).AssertJSONPath("status", "email-change-invalid")

	for _, row := range changeRows(t, client) {
		if row.ConfirmedAt != nil || row.RevertedAt != nil {
			t.Errorf("a token for another change did something: %+v", row)
		}
	}
	if addressOf(t, client, taylor) != "taylor@example.test" || addressOf(t, client, ada) != "ada@example.test" {
		t.Error("an address moved")
	}
}

func TestEachLinksTokenWorksOnlyOnItsOwnRoute(t *testing.T) {
	parallel(t)

	client, fake := changingEmails(t, emailChanges())
	id := createUser(t, client, "taylor@example.test")
	askFor(t, signedInBrowser(t, client, "Browser 1"), "new@example.test")
	change, _, confirm := linkParts(t, confirmFromNew(t, fake, "new@example.test"))
	notice := changeLinksIn(t, fake, "taylor@example.test", "Your email address is being changed", "/email-changes/")
	_, _, current := linkParts(t, notice[0])
	_, _, revert := linkParts(t, notice[1])

	stranger := browser(client, "Stranger")
	postToken(stranger, change, "confirm", revert).AssertJSONPath("status", "email-change-invalid")
	postToken(stranger, change, "revert", confirm).AssertJSONPath("status", "email-change-invalid")
	postToken(stranger, change, "revert", current).AssertJSONPath("status", "email-change-invalid")

	row := changeRows(t, client)[0]
	if row.ConfirmedAt != nil || row.CurrentConfirmedAt != nil || row.RevertedAt != nil || addressOf(t, client, id) != "taylor@example.test" {
		t.Errorf("a token on the wrong route did something: %+v", row)
	}

	// Each still works where it belongs.
	postToken(stranger, change, "confirm", confirm).AssertJSONPath("status", "email-change-confirmed")
}

func TestARecoveryCodeDoesntSkipTheCurrentAddress(t *testing.T) {
	parallel(t)

	client, _ := changingEmails(t, emailChanges())
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)
	// Both long established, so only the factor proved decides.
	longAgo := date.Now(client.Context()).UTC().Truncate(time.Second).AddDate(0, 0, -30)
	if _, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Update(client.Context(), db.Values{"created_at": longAgo, "confirmed_at": longAgo}); err != nil {
		t.Fatal(err)
	}
	here := browser(client, "Browser 1")
	passwordStep(t, here, "taylor@example.test")
	answer(here, "recovery", codes[0]).AssertOK().AssertJSONPath("status", "authenticated")

	askFor(t, here, "new@example.test")

	here.GetJSON("/user/email").AssertJSONPath("pending.needsCurrentConfirmation", true)
	if row := changeRows(t, client)[0]; row.CurrentToken == nil {
		t.Error("a recovery code skipped the current address's confirmation")
	}
}
