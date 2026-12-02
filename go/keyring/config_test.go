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
		"Limits.PerAccount":       func(cfg *keyring.Config) { cfg.Limits.PerAccount = 0 },
		"Limits.Consecutive":      func(cfg *keyring.Config) { cfg.Limits.Consecutive = -1 },
		"Sessions.Max":            func(cfg *keyring.Config) { cfg.Sessions.Max = -1 },
		"Sessions.Idle":           func(cfg *keyring.Config) { cfg.Sessions.Idle = 500 * time.Millisecond },
		"Sessions.RememberIdle":   func(cfg *keyring.Config) { cfg.Sessions.RememberIdle = -time.Hour },
		"Sessions.Absolute":       func(cfg *keyring.Config) { cfg.Sessions.Absolute = 0 },
		"PendingLogins":           func(cfg *keyring.Config) { cfg.PendingLogins = 0 },
		"EstablishedAfter":        func(cfg *keyring.Config) { cfg.EstablishedAfter = -time.Hour },
		"Limits.RememberNamesFor": func(cfg *keyring.Config) { cfg.Limits.RememberNamesFor = -time.Hour },
		"Limits.LongestLock":      func(cfg *keyring.Config) { cfg.Limits.LongestLock = 0 },
		"Limits.LongestIPLock":    func(cfg *keyring.Config) { cfg.Limits.LongestIPLock = -time.Minute },
		"Devices.CookieLifetime":  func(cfg *keyring.Config) { cfg.Devices.CookieLifetime = -time.Hour },
		"Devices.TrustFor":        func(cfg *keyring.Config) { cfg.Devices.TrustFor = -time.Hour },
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
		cfg.Limits.RememberNamesFor, cfg.EstablishedAfter, cfg.Devices.TrustFor = 0, 0, 0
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

func TestAUserTypeKeyringCantReadStopsTheApplicationStarting(t *testing.T) {
	type noEmail struct {
		ID       int64
		Password string
	}
	type textID struct {
		ID       string
		Email    string
		Password *string
	}
	type numberPassword struct {
		ID            uint
		Email         *string
		Password      int
		RememberToken string
	}
	type noRememberToken struct {
		ID       int64
		Email    string
		Password *string
	}
	type numberRememberToken struct {
		ID            int64
		Email         string
		Password      string
		RememberToken int
	}

	for name, k := range map[string]laravel.Package{
		"no Email":               keyring.New[noEmail](),
		"a text ID":              keyring.New[textID](),
		"a number password":      keyring.New[numberPassword](),
		"no RememberToken":       keyring.New[noRememberToken](),
		"a number RememberToken": keyring.New[numberRememberToken](),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}})
			if err == nil || !strings.Contains(err.Error(), "keyring: users sign in as") {
				t.Errorf("the application started with %v, want Keyring to refuse the user type", err)
			}
		})
	}
}
