package hooks_test

import (
	"reflect"
	"testing"
)

func TestTheSessionRecordsHookAnswersTheUsersRecordsWithTheSweepsNotes(t *testing.T) {
	client := newApp(t)
	client.FreezeSecond()
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "someone@example.test"}).AssertCreated()
	signedIn := func(email, agent string) func(path string) {
		browser := client.NewBrowser().WithHeader("Accept", "application/json").WithHeader("User-Agent", agent)
		browser.PostJSON("/login", map[string]any{"email": email, "password": "correct horse battery staple"}).AssertOK()

		return func(path string) { browser.PostJSON(path, map[string]any{}).AssertNoContent() }
	}
	signOut := signedIn("taylor@example.test", "Browser 1")
	signedIn("taylor@example.test", "Browser 2")
	signedIn("someone@example.test", "Browser 3")
	client.Travel(1)
	signOut("/logout")

	res := client.PostJSON("/_keyring-test/session-records", map[string]any{"email": "Taylor@Example.test"}).AssertOK()
	records := res.JSON[map[string][]map[string]any]()["records"]

	reasons := map[any]map[string]any{}
	for _, record := range records {
		reasons[record["end_reason"]] = record
	}
	want := map[any]map[string]any{
		"logged_out": {"ended": true, "end_reason": "logged_out", "announced": true, "announce_attempts": float64(0)},
		nil:          {"ended": false, "end_reason": nil, "announced": false, "announce_attempts": float64(0)},
	}
	if len(records) != 2 || !reflect.DeepEqual(reasons, want) {
		t.Errorf("the hook answered %v, want the user's two records", records)
	}

	client.PostJSON("/_keyring-test/session-records", map[string]any{"email": "nobody@example.test"}).AssertNotFound()
}
