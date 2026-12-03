package hooks_test

import (
	"regexp"
	"testing"
)

func TestTheSecurityLogHookAnswersTheUsersRowsAsTheTableHoldsThem(t *testing.T) {
	client := newApp(t)
	client.FreezeSecond()
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "taylor@example.test"}).AssertCreated()
	client.PostJSON("/_keyring-test/users", map[string]any{"email": "someone@example.test"}).AssertCreated()
	browser := client.NewBrowser().WithHeader("Accept", "application/json").WithHeader("User-Agent", "Browser 1")

	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "wrong"}).AssertStatus(422)
	browser.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": "correct horse battery staple"}).AssertOK()
	browser.PostJSON("/login", map[string]any{"email": "someone@example.test", "password": "wrong"})

	res := client.PostJSON("/_keyring-test/security-log", map[string]any{"email": "Taylor@Example.test"}).AssertOK()
	events := res.JSON[map[string][]map[string]any]()["events"]
	if len(events) != 3 {
		t.Fatalf("the hook answered %d events, want the user's 3", len(events))
	}

	now := client.Now().UTC().Format("2006-01-02 15:04:05")
	failed := events[0]
	want := map[string]any{
		"type": "factor_failed", "severity": "warning", "factor": "password", "device_id": nil,
		"user_agent": "Browser 1", "meta": nil, "seen_at": nil, "created_at": now,
	}
	for key, value := range want {
		if failed[key] != value {
			t.Errorf("the failure's %s is %v, want %v", key, failed[key], value)
		}
	}
	if len(failed) != 10 {
		t.Errorf("an event has the fields %v, want the ten contract/src/hooks.ts reads", failed)
	}
	if id, _ := failed["request_id"].(string); !regexp.MustCompile(`^.{1,64}$`).MatchString(id) {
		t.Errorf("the failure's request ID is %q", id)
	}

	// The details decoded, as the PHP hook answers them.
	res.AssertJSONPath("events.1.type", "signed_in").
		AssertJSONPath("events.1.meta", map[string]any{"factors": []any{"password"}}).
		AssertJSONPath("events.2.type", "new_device").
		AssertJSONPath("events.2.meta.device", "Unknown device")
}

func TestTheSecurityLogHookAnswersA404ForAnAddressNobodyHasAndA422ForNone(t *testing.T) {
	client := newApp(t)

	client.PostJSON("/_keyring-test/security-log", map[string]any{"email": "nobody@example.test"}).AssertNotFound()
	client.PostJSON("/_keyring-test/security-log", map[string]any{}).AssertStatus(422)
}
