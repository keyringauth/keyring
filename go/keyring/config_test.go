package keyring_test

import (
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

func TestSettingsThatCantWorkStopTheApplicationStarting(t *testing.T) {
	for _, c := range []struct {
		name, setting string
		change        func(cfg *keyring.Config)
	}{
		{"Limits.PerAccount", "Limits.PerAccount", func(cfg *keyring.Config) { cfg.Limits.PerAccount = 0 }},
		{"Username", "Username", func(cfg *keyring.Config) { cfg.Username = "" }},
		{"Username of spaces", "Username", func(cfg *keyring.Config) { cfg.Username = " " }},
		{"Limits.Consecutive", "Limits.Consecutive", func(cfg *keyring.Config) { cfg.Limits.Consecutive = -1 }},
		{"Limits.PerIP", "Limits.PerIP", func(cfg *keyring.Config) { cfg.Limits.PerIP = -1 }},
		{"Limits.ConsecutiveElsewhere", "Limits.ConsecutiveElsewhere", func(cfg *keyring.Config) { cfg.Limits.ConsecutiveElsewhere = -1 }},
		{"Limits.LockAfter", "Limits.LockAfter", func(cfg *keyring.Config) { cfg.Limits.LockAfter = -1 }},
		{"Timebox", "Timebox", func(cfg *keyring.Config) { cfg.Timebox = -time.Millisecond }},
		{"Sessions.Levels.AAL2.Idle", "Sessions.Levels.AAL2.Idle", func(cfg *keyring.Config) { cfg.Sessions.Levels.AAL2.Idle = -time.Hour }},
		{"Sessions.Levels.AAL2.Absolute", "Sessions.Levels.AAL2.Absolute", func(cfg *keyring.Config) { cfg.Sessions.Levels.AAL2.Absolute = 500 * time.Millisecond }},
		{"Sessions.Levels.AAL3.Idle", "Sessions.Levels.AAL3.Idle", func(cfg *keyring.Config) { cfg.Sessions.Levels.AAL3.Idle = time.Millisecond }},
		{"Sessions.Levels.AAL3.Absolute", "Sessions.Levels.AAL3.Absolute", func(cfg *keyring.Config) { cfg.Sessions.Levels.AAL3.Absolute = -time.Second }},
		{"Limits.SessionChanges", "Limits.SessionChanges", func(cfg *keyring.Config) { cfg.Limits.SessionChanges = -1 }},
		{"Limits.SessionChangesPerUser", "Limits.SessionChangesPerUser", func(cfg *keyring.Config) { cfg.Limits.SessionChangesPerUser = -1 }},
		{"Sessions.Max", "Sessions.Max", func(cfg *keyring.Config) { cfg.Sessions.Max = -1 }},
		{"Sessions.Idle", "Sessions.Idle", func(cfg *keyring.Config) { cfg.Sessions.Idle = 500 * time.Millisecond }},
		{"Sessions.RememberIdle", "Sessions.RememberIdle", func(cfg *keyring.Config) { cfg.Sessions.RememberIdle = -time.Hour }},
		{"Sessions.Absolute", "Sessions.Absolute", func(cfg *keyring.Config) { cfg.Sessions.Absolute = 0 }},
		{"Sessions.RememberGrace", "Sessions.RememberGrace", func(cfg *keyring.Config) { cfg.Sessions.RememberGrace = -time.Second }},
		{"PendingLogins", "PendingLogins", func(cfg *keyring.Config) { cfg.PendingLogins = 0 }},
		{"EstablishedAfter", "EstablishedAfter", func(cfg *keyring.Config) { cfg.EstablishedAfter = -time.Hour }},
		{"Limits.RememberNamesFor", "Limits.RememberNamesFor", func(cfg *keyring.Config) { cfg.Limits.RememberNamesFor = -time.Hour }},
		{"Limits.LongestLock", "Limits.LongestLock", func(cfg *keyring.Config) { cfg.Limits.LongestLock = 0 }},
		{"Limits.LongestLock under a second", "Limits.LongestLock", func(cfg *keyring.Config) { cfg.Limits.LongestLock = 500 * time.Millisecond }},
		{"Limits.LongestIPLock", "Limits.LongestIPLock", func(cfg *keyring.Config) { cfg.Limits.LongestIPLock = -time.Minute }},
		{"Limits.LongestIPLock under a second", "Limits.LongestIPLock", func(cfg *keyring.Config) { cfg.Limits.LongestIPLock = time.Millisecond }},
		{"Devices.CookieLifetime", "Devices.CookieLifetime", func(cfg *keyring.Config) { cfg.Devices.CookieLifetime = -time.Hour }},
		{"LastLoginMethod.CookieLifetime under a minute", "LastLoginMethod.CookieLifetime", func(cfg *keyring.Config) {
			cfg.Features.LastLoginMethod = true
			cfg.LastLoginMethod.CookieLifetime = 30 * time.Second
		}},
		{"LastLoginMethod.CookieLifetime assigned whole", "LastLoginMethod.CookieLifetime", func(cfg *keyring.Config) {
			cfg.Features.LastLoginMethod = true
			cfg.LastLoginMethod = keyring.LastLoginMethod{HTTPOnly: true}
		}},
		{"Devices.TrustFor", "Devices.TrustFor", func(cfg *keyring.Config) {
			cfg.Features.Devices = true
			cfg.Devices.TrustFor = -time.Hour
		}},
		{"Devices.Limit", "Devices.Limit", func(cfg *keyring.Config) {
			cfg.Features.Devices = true
			cfg.Devices.Limit = -1
		}},
		{"SecurityLog.Refusals", "SecurityLog.Refusals", func(cfg *keyring.Config) { cfg.SecurityLog.Refusals = -1 }},
		{"SecurityLog.RefusalsPer", "SecurityLog.RefusalsPer", func(cfg *keyring.Config) { cfg.SecurityLog.RefusalsPer = 0 }},
		{"Factors.TotpWindow wider than one", "Factors.TotpWindow", func(cfg *keyring.Config) { cfg.Factors.TotpWindow = 2 }},
		{"Factors.TotpWindow negative", "Factors.TotpWindow", func(cfg *keyring.Config) { cfg.Factors.TotpWindow = -1 }},
		{"Factors.RecoveryCodes", "Factors.RecoveryCodes", func(cfg *keyring.Config) { cfg.Factors.RecoveryCodes = 0 }},
		{"Limits.Forms", "Limits.Forms", func(cfg *keyring.Config) { cfg.Limits.Forms = -1 }},
		{"Limits.GuestForms", "Limits.GuestForms", func(cfg *keyring.Config) { cfg.Limits.GuestForms = -1 }},
		{"Risk.Levels left at zero", "Risk.Levels", func(cfg *keyring.Config) { cfg.Risk = keyring.RiskSettings{Store: "redis"} }},
		{"Risk.Levels out of order", "Risk.Levels", func(cfg *keyring.Config) { cfg.Risk.Levels.High = 95 }},
		{"Risk.RecentChange", "Risk.RecentChange", func(cfg *keyring.Config) { cfg.Risk.RecentChange = -time.Hour }},
		{"Limits.Pages", "Limits.Pages", func(cfg *keyring.Config) { cfg.Limits.Pages = -1 }},
		{"Limits.Notices", "Limits.Notices", func(cfg *keyring.Config) { cfg.Limits.Notices = -1 }},
		{"Limits.NoticesPer", "Limits.NoticesPer", func(cfg *keyring.Config) { cfg.Limits.NoticesPer = 500 * time.Millisecond }},
		{"Devices.ReportLinkFor", "Devices.ReportLinkFor", func(cfg *keyring.Config) {
			cfg.Features.Devices = true
			cfg.Devices.ReportLinkFor = 0
		}},
		{"Notifications.Off", "Notifications.Off", func(cfg *keyring.Config) { cfg.Notifications.Off = []string{"new_devices"} }},
		{"Limits.Codes", "Limits.Codes", func(cfg *keyring.Config) {
			cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()
			cfg.Limits.Codes = 0
		}},
		{"Limits.CodesPer", "Limits.CodesPer", func(cfg *keyring.Config) {
			cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()
			cfg.Limits.CodesPer = time.Millisecond
		}},
		{"Sessions.ContinueAsGuest", "Sessions.ContinueAsGuest", func(cfg *keyring.Config) { cfg.Sessions.ContinueAsGuest = []string{"docs.*", " "} }},
		{"Impersonation.SignOutRoutes", "Impersonation.SignOutRoutes", func(cfg *keyring.Config) { cfg.Impersonation.SignOutRoutes = []string{"account.sign-out", ""} }},
		{"Passwords.Max under the minimum", "Passwords.Max", func(cfg *keyring.Config) { cfg.Passwords.Max = 14 }},
		{"Passwords.Max under the minimum with a second factor", "Passwords.Max", func(cfg *keyring.Config) {
			cfg.Passwords.MinWithoutMFA, cfg.Passwords.MinWithMFA, cfg.Passwords.Max = 8, 12, 10
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](c.change)}})
			if err == nil || !strings.Contains(err.Error(), "keyring: "+c.setting+" is") {
				t.Errorf("the application started with %v, want Keyring to refuse %s", err, c.setting)
			}
		})
	}
}

func TestTheDefaultsAndZeroForNoLimitStart(t *testing.T) {
	k := keyring.New[user](func(cfg *keyring.Config) {
		cfg.Limits.PerIP, cfg.Limits.Consecutive, cfg.Limits.ConsecutiveElsewhere = 0, 0, 0
		cfg.Sessions.Max, cfg.Sessions.Idle, cfg.Sessions.RememberIdle = 0, 0, 0
		cfg.Limits.RememberNamesFor, cfg.EstablishedAfter, cfg.Devices.TrustFor = 0, 0, 0
		cfg.SecurityLog.Refusals, cfg.SecurityLog.RefusalsPer = 0, 0
		cfg.Limits.SessionChanges, cfg.Limits.SessionChangesPerUser = 0, 0
		cfg.Factors.TotpWindow = 0
		cfg.Limits.Forms, cfg.Limits.GuestForms, cfg.Limits.Pages = 0, 0, 0
		cfg.Limits.Notices, cfg.Limits.NoticesPer = 0, 0
		// Only read with a code factor on.
		cfg.Limits.Codes, cfg.Limits.CodesPer = 0, 0
		cfg.Notifications.Off = []string{"new_device", "already_registered"}
	})
	if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}}); err != nil && strings.Contains(err.Error(), "keyring:") {
		t.Errorf("Keyring refused to start: %v", err)
	}
}

func TestALastLoginMethodCookieLifetimeOfAMinuteStartsAndIsntCheckedWithTheFeatureOff(t *testing.T) {
	for _, change := range []func(cfg *keyring.Config){
		func(cfg *keyring.Config) {
			cfg.Features.LastLoginMethod = true
			cfg.LastLoginMethod.CookieLifetime = time.Minute
		},
		func(cfg *keyring.Config) { cfg.LastLoginMethod.CookieLifetime = 0 },
	} {
		if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](change)}}); err != nil && strings.Contains(err.Error(), "keyring:") {
			t.Errorf("Keyring refused to start: %v", err)
		}
	}
}

func TestALastLoginMethodCookieAnotherCookieHasStopsTheApplicationStarting(t *testing.T) {
	for _, name := range []string{"laravel_session", "my_device", "__Host-known_device", "remembered_session", "__Secure-remembered_session", "known_browser"} {
		k := keyring.New[user](func(cfg *keyring.Config) {
			cfg.Features.LastLoginMethod = true
			cfg.Devices.Cookie = "my_device"
			cfg.LastLoginMethod.Cookie = name
		})
		if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}}); err == nil || !strings.Contains(err.Error(), "which another cookie has") {
			t.Errorf("%s started with %v", name, err)
		}
	}
	for _, change := range []func(cfg *keyring.Config){
		func(cfg *keyring.Config) {
			cfg.Features.LastLoginMethod = true
			cfg.LastLoginMethod.Cookie = "signed_in_with"
		},
		func(cfg *keyring.Config) { cfg.LastLoginMethod.Cookie = "known_device" },
	} {
		if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[user](change)}}); err != nil && strings.Contains(err.Error(), "keyring:") {
			t.Errorf("Keyring refused to start: %v", err)
		}
	}
}

func TestWithDevicesOffTheirSettingsArentChecked(t *testing.T) {
	k := keyring.New[user](func(cfg *keyring.Config) {
		cfg.Features.Devices = false
		cfg.Devices.ReportLinkFor = 0
		cfg.Devices.Limit = -1
		cfg.Devices.TrustFor = -time.Hour
	})
	if _, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}}); err != nil && strings.Contains(err.Error(), "keyring:") {
		t.Errorf("Keyring refused to start with devices off: %v", err)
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
		stubAuth
		ID       int64
		Password string
	}
	type textID struct {
		stubAuth
		ID       string
		Email    string
		Password *string
	}
	type numberPassword struct {
		stubAuth
		ID            uint
		Email         *string
		Password      int
		RememberToken string
	}
	type noRememberToken struct {
		stubAuth
		ID       int64
		Email    string
		Password *string
	}
	type numberRememberToken struct {
		stubAuth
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
