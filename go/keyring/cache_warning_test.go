package keyring_test

import (
	"strings"
	"testing"

	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"
)

// warnings counts the lines the capture holds that warn of a per-process
// cache.
func warnings(capture *logged) int {
	capture.mu.Lock()
	defer capture.mu.Unlock()

	count := 0
	for _, record := range capture.records {
		if strings.HasPrefix(record.Message, "Keyring keeps its rate limits") {
			count++
		}
	}

	return count
}

func TestACacheOnlyThisProcessSeesIsWarnedOfOnce(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, keyring.New[user](), laraveltest.Env(map[string]string{"APP_ENV": "local", "CACHE_STORE": "memory"}))

	client.GetJSON("/login").AssertOK()
	client.GetJSON("/login").AssertOK()

	if count := warnings(capture); count != 1 {
		t.Fatalf("the memory store was warned of %d times, want once", count)
	}
	_, attrs, _ := capture.line(capture.records[0].Message)
	if attrs["keyring.cache_store"] != "memory" {
		t.Errorf("the warning names the store %q", attrs["keyring.cache_store"])
	}
}

func TestASharedCacheIsntWarnedOf(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, keyring.New[user](), laraveltest.Env(map[string]string{"APP_ENV": "local", "CACHE_STORE": "database"}))

	client.GetJSON("/login").AssertOK()

	if count := warnings(capture); count != 0 {
		t.Errorf("a database store was warned of %d times", count)
	}
}

func TestTestsArentWarnedOfTheirMemoryCache(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, keyring.New[user]())

	client.GetJSON("/login").AssertOK()

	if count := warnings(capture); count != 0 {
		t.Errorf("a test's memory store was warned of %d times", count)
	}
}

// The discard store keeps nothing, so its locks hold nothing back either,
// as the Rust crate's cache_is_process_local() has it.
func TestACacheThatKeepsNothingIsWarnedOf(t *testing.T) {
	capture := captureLog(t)
	client := newApp(t, keyring.New[user](), laraveltest.Env(map[string]string{"APP_ENV": "local", "CACHE_STORE": "discard"}))

	client.GetJSON("/login").AssertOK()

	if count := warnings(capture); count != 1 {
		t.Errorf("the discard store was warned of %d times, want once", count)
	}
}

func TestSigningOutWarnsOfACacheThatKeepsNothing(t *testing.T) {
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"CACHE_STORE": "discard"}))
	createUser(t, client, consoleEmail)

	client.Command("keyring:sign-out " + consoleEmail).AssertSuccessful().
		AssertErrorOutputContains("The default cache store is this process's alone")
}
