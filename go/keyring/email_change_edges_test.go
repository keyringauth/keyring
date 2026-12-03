package keyring_test

import (
	"strings"
	"testing"
)

// The edges of an email change's links: which address confirms first, and
// links pressed late, twice, or against the wrong change.

func TestTheCurrentAddressMayConfirmFirst(t *testing.T) {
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

	pressLink(t, browser(client, "Elsewhere"), changeLinkIn(t, fake, "new@example.test", "Confirm your new email address", "/email-changes/")).
		AssertOK().AssertJSONPath("status", "email-changed")
	if addressOf(t, client, id) != "new@example.test" {
		t.Error("the change didn't apply once both addresses confirmed")
	}
}
