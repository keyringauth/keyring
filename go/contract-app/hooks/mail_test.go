package hooks_test

import (
	"strings"
	"testing"
)

func TestTheMailHookAnswersTheEmailSentToAnAddressOldestFirst(t *testing.T) {
	client := newApp(t)
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	browser := client.NewBrowser().WithHeader("Accept", "application/json").WithHeader("User-Agent", "Browser 1")
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "correct horse battery staple"}).AssertOK()

	// Any case, and the address needn't have an account.
	res := client.PostJSON("/_keyring-test/mail", map[string]any{"email": "Taylor@Example.test"}).AssertOK()
	mail := res.JSON[map[string][]map[string]any]()["mail"]
	if len(mail) != 1 || len(mail[0]) != 3 || mail[0]["subject"] != "New sign-in to your account" {
		t.Fatalf("the hook answered %v, want the new device email alone", mail)
	}
	text, _ := mail[0]["text"].(string)
	html, _ := mail[0]["html"].(string)
	if !strings.Contains(text, "This wasn't me: http://localhost/devices/") || !strings.Contains(html, `<a href="http://localhost/devices/`) {
		t.Errorf("the email's bodies are %q and %q", text, html)
	}

	client.PostJSON("/_keyring-test/mail", map[string]any{"email": "nobody@example.test"}).AssertOK().AssertExactJSON(map[string]any{"mail": []any{}})
	client.PostJSON("/_keyring-test/mail", map[string]any{}).AssertStatus(422)
}
