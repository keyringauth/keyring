package keyring_test

import (
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"
)

func TestSettingsThatCantWorkStopTheApplicationStarting(t *testing.T) {
	for setting, change := range map[string]func(cfg *keyring.Config){
		"Limits.PerAccount":     func(cfg *keyring.Config) { cfg.Limits.PerAccount = 0 },
		"Limits.Consecutive":    func(cfg *keyring.Config) { cfg.Limits.Consecutive = -1 },
		"Sessions.Max":          func(cfg *keyring.Config) { cfg.Sessions.Max = -1 },
		"Sessions.Idle":         func(cfg *keyring.Config) { cfg.Sessions.Idle = 500 * time.Millisecond },
		"Sessions.RememberIdle": func(cfg *keyring.Config) { cfg.Sessions.RememberIdle = -time.Hour },
		"Sessions.Absolute":     func(cfg *keyring.Config) { cfg.Sessions.Absolute = 0 },
	} {
		t.Run(setting, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](change)}})
			if err == nil || !strings.Contains(err.Error(), "keyring: "+setting+" is") {
				t.Errorf("the application started with %v, want Keyring to refuse %s", err, setting)
			}
		})
	}
}

func TestTheDefaultsAndZeroForNoLimitStart(t *testing.T) {
	k := keyring.New[user](func(cfg *keyring.Config) {
		cfg.Limits.PerIP, cfg.Limits.Consecutive, cfg.Limits.ConsecutiveElsewhere = 0, 0, 0
		cfg.Sessions.Max, cfg.Sessions.Idle, cfg.Sessions.RememberIdle = 0, 0, 0
	})
	if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}}); err != nil && strings.Contains(err.Error(), "keyring:") {
		t.Errorf("Keyring refused to start: %v", err)
	}
}

func TestWithNoIdleLimitASessionUnusedForLongCarriesOn(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Sessions.Idle = 0
	}), laraveltest.Env(map[string]string{"SESSION_LIFETIME": "100000"}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	client.Travel(10 * 24 * time.Hour)

	if !signedIn(t, b) {
		t.Error("a session with no idle limit was signed out for going unused")
	}
	b.GetJSON("/user/sessions").AssertOK().AssertJSONCount("sessions", 1)
}
