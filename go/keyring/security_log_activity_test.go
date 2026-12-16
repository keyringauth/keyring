package keyring_test

import (
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"go.laravel.com/db"
	"go.laravel.com/mailtest"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

func activityTypes(events []keyring.SecurityEvent) []string {
	types := make([]string, 0, len(events))
	for _, event := range events {
		types = append(types, event.Type)
	}

	return types
}

func TestActivityListsTheUsersOwnNewestFirst(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	someone := &user{ID: createUser(t, client, "someone@example.test")}
	k := keyring.From[user](client.Context())

	// Empty activity returns a non-nil empty slice.
	empty, err := k.Activity(client.Context(), owner, 25)
	if err != nil {
		t.Fatal(err)
	}
	if empty == nil || len(empty) != 0 {
		t.Fatalf("empty activity returned %#v, want non-nil empty slice", empty)
	}

	k.Record(client.Context(), keyring.Entry[user]{Type: "signed_in", User: owner})
	client.Travel(time.Second)
	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.token_issued", User: owner})
	k.Record(client.Context(), keyring.Entry[user]{Type: "signed_out", User: owner})
	k.Record(client.Context(), keyring.Entry[user]{Type: "signed_in", User: someone})

	got, err := k.Activity(client.Context(), owner, 25)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"signed_out", "acme.token_issued", "signed_in"}
	if !slices.Equal(activityTypes(got), want) {
		t.Errorf("Activity returned %q, want %q", activityTypes(got), want)
	}

	// Zero or negative limit defaults to 25.
	for range 30 {
		k.Record(client.Context(), keyring.Entry[user]{Type: "acme.tick", User: owner})
	}
	for _, limit := range []int{0, -1} {
		defaulted, err := k.Activity(client.Context(), owner, limit)
		if err != nil {
			t.Fatal(err)
		}
		if len(defaulted) != 25 {
			t.Errorf("Activity(..., %d) returned %d entries, want 25", limit, len(defaulted))
		}
	}
}

func TestActivityLeavesOutUnlistedTypesWithoutThemTakingUpItsLimit(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.SecurityLog.Unlisted = []string{"acme.token_issued"}
	}))
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	k := keyring.From[user](client.Context())

	k.Record(client.Context(), keyring.Entry[user]{Type: "signed_in", User: owner})
	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.exported_data", User: owner})
	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.token_issued", User: owner})
	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.token_issued", User: owner})

	got, err := k.Activity(client.Context(), owner, 2)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"acme.exported_data", "signed_in"}
	if !slices.Equal(activityTypes(got), want) {
		t.Errorf("Activity returned %q, want %q", activityTypes(got), want)
	}
}

func TestUnlistedEntriesStillCountAndAlert(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.SecurityLog.Unlisted = []string{"acme.token_issued"}
		cfg.SecurityLog.Alerts = []string{"acme.token_issued"}
	}))
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	k := keyring.From[user](client.Context())

	k.Record(client.Context(), keyring.Entry[user]{Type: "acme.token_issued", User: owner})

	got, err := k.Activity(client.Context(), owner, 25)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("Activity included unlisted entries: %q", activityTypes(got))
	}
	if count := k.CountEntries(client.Context(), owner, "acme.token_issued", time.Minute, ""); count != 1 {
		t.Errorf("CountEntries = %d, want 1", count)
	}
	if alerts := k.PullAlerts(client.Context(), owner, nil); len(alerts) != 1 || alerts[0].Type != "acme.token_issued" {
		t.Errorf("PullAlerts = %q, want [acme.token_issued]", activityTypes(alerts))
	}
}

func TestUnlistedActivityTypesNeverLeavesOutKeyringsOwnTypesHoweverSpelled(t *testing.T) {
	parallel(t)

	spellings := []struct {
		name     string
		value    string
		recorded string
	}{
		{"as it is", "signed_out", "signed_out"},
		{"in capitals", "Signed_Out", "signed_out"},
		{"with a space after it", "signed_out ", "signed_out"},
		{"with an accent", "sígned_out", "signed_out"},
		{"in full-width letters", "ｓｉｇｎｅｄ＿ｏｕｔ", "signed_out"},
		{"with a character that does not show", "signed\u200B_out", "signed_out"},
		{"with a sharp s", "ßigned_out", "signed_out"},
		{"with Arabic tatweel", "signed_in\u0640", "signed_in"},
		{"with NKo lajanyalan", "signed_in\u07FA", "signed_in"},
		{"with Mongolian nirugu", "signed_in\u180A", "signed_in"},
		{"with squared Latin A", "\U0001F170ccount_locked", "account_locked"},
		{"impersonation type while ShowInActivity is on", "impersonation_started", "impersonation_started"},
		{"Go port own type", "password_outcome_unknown", "password_outcome_unknown"},
	}

	for _, tc := range spellings {
		t.Run(tc.name, func(t *testing.T) {
			client := newApp(t, quick(func(cfg *keyring.Config) {
				cfg.SecurityLog.Unlisted = []string{tc.value, "acme.token_issued"}
			}))
			owner := &user{ID: createUser(t, client, "taylor@example.test")}
			k := keyring.From[user](client.Context())

			k.Record(client.Context(), keyring.Entry[user]{Type: tc.recorded, User: owner})
			k.Record(client.Context(), keyring.Entry[user]{Type: "acme.token_issued", User: owner})

			if got := k.UnlistedActivityTypes(); !slices.Equal(got, []string{"acme.token_issued"}) {
				t.Errorf("UnlistedActivityTypes() = %q, want [acme.token_issued]", got)
			}
			listed, err := k.Activity(client.Context(), owner, 25)
			if err != nil {
				t.Fatal(err)
			}
			if got := activityTypes(listed); !slices.Equal(got, []string{tc.recorded}) {
				t.Errorf("Activity() = %q, want [%s]", got, tc.recorded)
			}
		})
	}
}

func TestActivityExcludesUnnamedRowsAndOtherAuthenticatableTypes(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	k := keyring.From[user](client.Context())

	k.Record(client.Context(), keyring.Entry[user]{Type: "signed_in", User: owner})
	k.Record(client.Context(), keyring.Entry[user]{Type: "factor_failed", User: nil})

	now := client.Now().UTC().Truncate(time.Second)
	for _, row := range []db.Values{
		{
			"id": "01j00000000000000000000011", "authenticatable_type": `App\Models\Admin`, "authenticatable_id": owner.ID,
			"type": "signed_out", "severity": "info", "created_at": now,
		},
		{
			"id": "01j00000000000000000000012", "authenticatable_type": `App\Models\User`, "authenticatable_id": nil,
			"type": "locked_out", "severity": "warning", "created_at": now,
		},
	} {
		if err := db.Table("keyring_events").Insert(client.Context(), row); err != nil {
			t.Fatal(err)
		}
	}

	got, err := k.Activity(client.Context(), owner, 25)
	if err != nil {
		t.Fatal(err)
	}
	if types := activityTypes(got); !slices.Equal(types, []string{"signed_in"}) {
		t.Errorf("Activity() = %q, want [signed_in]", types)
	}
}

func TestImpersonationEntriesInActivityFollowShowInActivity(t *testing.T) {
	parallel(t)

	t.Run("shown by default", func(t *testing.T) {
		client := impersonatingApp(t, impersonation(&gate{}))
		b, p := started(t, client, false)
		b.DeleteJSON("/impersonate").AssertOK()
		k := keyring.From[user](client.Context())

		if got := k.UnlistedActivityTypes(); len(got) != 0 {
			t.Errorf("UnlistedActivityTypes() = %q, want empty", got)
		}

		taylorEvents, err := k.Activity(client.Context(), &user{ID: p.taylor}, 25)
		if err != nil {
			t.Fatal(err)
		}
		if got := activityTypes(taylorEvents); !slices.Equal(got, []string{"impersonation_ended", "impersonation_started"}) {
			t.Errorf("impersonated user's Activity() = %q, want [impersonation_ended impersonation_started]", got)
		}

		adminEvents, err := k.Activity(client.Context(), &user{ID: p.admin}, 25)
		if err != nil {
			t.Fatal(err)
		}
		adminTypes := activityTypes(adminEvents)
		if !slices.Contains(adminTypes, "impersonation_started") || !slices.Contains(adminTypes, "impersonation_ended") {
			t.Errorf("impersonator's Activity() = %q, want both impersonation_started and impersonation_ended", adminTypes)
		}
	})

	t.Run("left out when ShowInActivity is false, while still logged", func(t *testing.T) {
		client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
			cfg.Impersonation.ShowInActivity = new(false)
			cfg.SecurityLog.Unlisted = []string{"acme.token_issued", "impersonation_started"}
		}))
		b, p := started(t, client, false)
		k := keyring.From[user](client.Context())

		k.Record(client.Context(), keyring.Entry[user]{Type: "acme.action_while_impersonated", User: &user{ID: p.taylor}})
		b.DeleteJSON("/impersonate").AssertOK()

		wantUnlisted := []string{"acme.token_issued", "impersonation_started", "impersonation_ended"}
		if got := k.UnlistedActivityTypes(); !slices.Equal(got, wantUnlisted) {
			t.Errorf("UnlistedActivityTypes() = %q, want %q", got, wantUnlisted)
		}

		taylorEvents, err := k.Activity(client.Context(), &user{ID: p.taylor}, 25)
		if err != nil {
			t.Fatal(err)
		}
		if got := activityTypes(taylorEvents); !slices.Equal(got, []string{"acme.action_while_impersonated"}) {
			t.Errorf("impersonated user's Activity() = %q, want [acme.action_while_impersonated]", got)
		}

		adminEvents, err := k.Activity(client.Context(), &user{ID: p.admin}, 25)
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range adminEvents {
			if event.Type == "impersonation_started" || event.Type == "impersonation_ended" {
				t.Errorf("impersonator's Activity() included %q with ShowInActivity off", event.Type)
			}
		}

		// Both are still in the security log table.
		if logged := loggedOf(t, client, "impersonation_started"); len(logged) != 2 {
			t.Errorf("impersonation_started logged %d times, want 2", len(logged))
		}
		if logged := loggedOf(t, client, "impersonation_ended"); len(logged) != 2 {
			t.Errorf("impersonation_ended logged %d times, want 2", len(logged))
		}
	})

	t.Run("shown when ShowInActivity is explicitly true", func(t *testing.T) {
		client := impersonatingApp(t, impersonation(&gate{}, func(cfg *keyring.Config) {
			cfg.Impersonation.ShowInActivity = new(true)
		}))
		b, p := started(t, client, false)
		b.DeleteJSON("/impersonate").AssertOK()
		k := keyring.From[user](client.Context())

		if got := k.UnlistedActivityTypes(); len(got) != 0 {
			t.Errorf("UnlistedActivityTypes() = %q, want empty", got)
		}
		taylorEvents, err := k.Activity(client.Context(), &user{ID: p.taylor}, 25)
		if err != nil {
			t.Fatal(err)
		}
		if got := activityTypes(taylorEvents); !slices.Equal(got, []string{"impersonation_ended", "impersonation_started"}) {
			t.Errorf("impersonated user's Activity() = %q, want [impersonation_ended impersonation_started]", got)
		}
	})
}

func TestRecordIPsUsingShortensTheAddressEverywhereWhileRateLimitsUseTheRealOne(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
		cfg.Limits.PerIP = 2
	}).RecordIPsUsing(func(*web.Request) string {
		return "203.0.113.0"
	})
	client := newApp(t, k)
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1").WithIP("203.0.113.42"), "taylor@example.test", password).AssertOK()

	for _, row := range events(t, client) {
		if text(row.IP) != "203.0.113.0" {
			t.Errorf("event %s has ip %s, want 203.0.113.0", row.Type, text(row.IP))
		}
	}
	for _, row := range sessionRows(t, client) {
		if text(row.IP) != "203.0.113.0" {
			t.Errorf("session %s has ip %s, want 203.0.113.0", row.ID, text(row.IP))
		}
	}
	for _, row := range deviceRows(t, client) {
		if text(row.IP) != "203.0.113.0" {
			t.Errorf("device %s has ip %s, want 203.0.113.0", row.ID, text(row.IP))
		}
	}

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 || !strings.Contains(sent[0].Text, "IP address: 203.0.113.0") {
		t.Fatalf("new_device notice did not carry shortened IP: %+v", sent)
	}

	// Rate limits still count by the real IP: two failures from .42 lock .42,
	// while .43 (which records the same 203.0.113.0) is still allowed.
	b42 := browser(client, "Browser 2").WithIP("203.0.113.42")
	signIn(b42, "nobody@example.test", wrong).AssertStatus(422)
	signIn(b42, "nobody@example.test", wrong).AssertStatus(422)
	signIn(b42, "nobody@example.test", wrong).AssertStatus(429)

	b43 := browser(client, "Browser 3").WithIP("203.0.113.43")
	signIn(b43, "nobody@example.test", wrong).AssertStatus(422)
}

func TestRecordIPsUsingReturningEmptyKeepsNoAddressAnywhere(t *testing.T) {
	parallel(t)

	locator, err := keyring.NewFakeLocator(keyring.Location{{Key: "country", Value: "GB"}})
	if err != nil {
		t.Fatal(err)
	}
	k := quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
		cfg.Devices.Locator = locator
		cfg.SecurityLog.Refusals = 2
	}).RecordIPsUsing(func(*web.Request) string {
		return ""
	})
	client := newApp(t, k)
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1").WithIP("203.0.113.7"), "taylor@example.test", password).AssertOK()

	for _, row := range events(t, client) {
		if row.IP != nil {
			t.Errorf("event %s has ip %q, want nil", row.Type, *row.IP)
		}
	}
	for _, row := range sessionRows(t, client) {
		if row.IP != nil {
			t.Errorf("session %s has ip %q, want nil", row.ID, *row.IP)
		}
	}
	for _, row := range deviceRows(t, client) {
		if row.IP != nil {
			t.Errorf("device %s has ip %q, want nil", row.ID, *row.IP)
		}
	}

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("expected 1 notice, got %d", len(sent))
	}
	if strings.Contains(sent[0].Text, "IP address") {
		t.Errorf("notice still contains IP address line:\n%s", sent[0].Text)
	}
	if !strings.Contains(sent[0].Text, "Location: United Kingdom") {
		t.Errorf("notice missing location line:\n%s", sent[0].Text)
	}

	// Refusal limits for unnamed entries still count per real IP.
	b1 := browser(client, "B1").WithIP("198.51.100.1")
	for range 4 {
		signIn(b1, "nobody@example.test", wrong).AssertStatus(422)
	}
	b2 := browser(client, "B2").WithIP("198.51.100.2")
	signIn(b2, "nobody@example.test", wrong).AssertStatus(422)

	var failed, limited int
	for _, row := range events(t, client) {
		switch row.Type {
		case "factor_failed":
			failed++
		case "refusals_limited":
			limited++
		}
	}
	// 2 from b1 + 1 from b2 = 3 factor_failed; 1 refusals_limited for b1.
	if failed != 3 || limited != 1 {
		t.Errorf("unnamed refusals: factor_failed=%d refusals_limited=%d, want 3 and 1", failed, limited)
	}
}

func TestCredentialStuffingComparesTheRecordedAddress(t *testing.T) {
	parallel(t)

	t.Run("matches failures under the recorded subnet", func(t *testing.T) {
		seen := &seenRisks{}
		k := quick().
			RecordIPsUsing(func(*web.Request) string { return "198.51.100.0" }).
			RiskSignals(keyring.CredentialStuffing{}).
			RespondToRisk(seen.respond)
		client := newApp(t, k)
		createUser(t, client, "taylor@example.test")

		for i, email := range []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test", "e@example.test"} {
			createUser(t, client, email)
			signIn(browser(client, "Stuffer").WithIP("198.51.100."+itoa(int64(10+i))), email, wrong).AssertStatus(422)
		}

		// Sign in from another address in the same recorded subnet.
		signIn(browser(client, "Taylor").WithIP("198.51.100.99"), "taylor@example.test", password).AssertOK()

		if findings := seen.last(t); !slices.Contains(findings, keyring.FindingCredentialStuffing) {
			t.Errorf("CredentialStuffing did not trigger on matching recorded IP; findings = %q", findings)
		}
	})

	t.Run("does not trigger when no address is recorded", func(t *testing.T) {
		seen := &seenRisks{}
		k := quick().
			RecordIPsUsing(func(*web.Request) string { return "" }).
			RiskSignals(keyring.CredentialStuffing{}).
			RespondToRisk(seen.respond)
		client := newApp(t, k)
		createUser(t, client, "taylor@example.test")

		for _, email := range []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test", "e@example.test"} {
			createUser(t, client, email)
			signIn(browser(client, "Stuffer").WithIP("198.51.100.1"), email, wrong).AssertStatus(422)
		}

		signIn(browser(client, "Taylor").WithIP("198.51.100.1"), "taylor@example.test", password).AssertOK()

		if findings := seen.last(t); slices.Contains(findings, keyring.FindingCredentialStuffing) {
			t.Errorf("CredentialStuffing triggered with no recorded IP; findings = %q", findings)
		}
	})
}

func TestRecordedIPRespectsRecordIPsUsingAndClientIP(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.ClientIP = func(r *web.Request) string {
			return r.Header.Get("Fly-Client-IP")
		}
	}))
	k := keyring.From[user](client.Context())

	req := web.NewRequest(httptest.NewRequest("GET", "/", nil))
	req.RemoteAddr = "192.0.2.5:1234"
	req.Header.Set("Fly-Client-IP", "198.51.100.7")

	if got := k.RecordedIP(req); got != "198.51.100.7" {
		t.Errorf("RecordedIP without recorder = %q, want 198.51.100.7", got)
	}

	k.RecordIPsUsing(func(*web.Request) string { return "198.51.100.0" })
	if got := k.RecordedIP(req); got != "198.51.100.0" {
		t.Errorf("RecordedIP with recorder = %q, want 198.51.100.0", got)
	}

	k.RecordIPsUsing(func(*web.Request) string { return "" })
	if got := k.RecordedIP(req); got != "" {
		t.Errorf("RecordedIP with empty recorder = %q, want empty", got)
	}

	// AccountsFrom returns 0 when RecordedIP is empty.
	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	if err := db.Table("keyring_events").Insert(client.Context(), db.Values{
		"id": "01j00000000000000000000001", "authenticatable_type": `App\Models\User`, "authenticatable_id": owner.ID,
		"type": "factor_failed", "severity": "warning", "created_at": client.Now().UTC().Truncate(time.Second),
	}); err != nil {
		t.Fatal(err)
	}
	if count := k.AccountsFrom(req.WithContext(client.Context()), "factor_failed", time.Hour, nil); count != 0 {
		t.Errorf("AccountsFrom with empty recorded IP = %d, want 0", count)
	}
}

func TestRecordIPsUsingEdgeCases(t *testing.T) {
	parallel(t)

	t.Run("panicking callback fails closed without leaking real IP", func(t *testing.T) {
		k := quick(func(cfg *keyring.Config) {
			cfg.Features.Devices = true
		}).RecordIPsUsing(func(*web.Request) string {
			panic("boom")
		})
		client := newApp(t, k)
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		signIn(browser(client, "Browser 1").WithIP("203.0.113.42"), "taylor@example.test", password).AssertOK()

		client.AssertReported(keyring.ErrIPRecorderPanickedForTest)

		for _, row := range events(t, client) {
			if row.IP != nil {
				t.Errorf("event %s leaked ip %q, want nil", row.Type, *row.IP)
			}
		}
		for _, row := range sessionRows(t, client) {
			if row.IP != nil {
				t.Errorf("session %s leaked ip %q, want nil", row.ID, *row.IP)
			}
		}
		for _, row := range deviceRows(t, client) {
			if row.IP != nil {
				t.Errorf("device %s leaked ip %q, want nil", row.ID, *row.IP)
			}
		}

		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 {
			t.Fatalf("expected 1 notice, got %d", len(sent))
		}
		if strings.Contains(sent[0].Text, "203.0.113.42") || strings.Contains(sent[0].Text, "IP address") {
			t.Errorf("notice leaked IP after panic:\n%s", sent[0].Text)
		}

		req := web.NewRequest(httptest.NewRequest("GET", "/", nil)).WithContext(client.Context())
		req.RemoteAddr = "203.0.113.42:1234"
		if got := keyring.From[user](client.Context()).RecordedIP(req); got != "" {
			t.Errorf("direct RecordedIP after panic = %q, want empty", got)
		}
	})

	t.Run("overlong values are capped to 45 runes", func(t *testing.T) {
		longASCII := strings.Repeat("a", 60)
		wantASCII := strings.Repeat("a", 45)
		longUTF8 := strings.Repeat("é", 60)
		wantUTF8 := strings.Repeat("é", 45)

		current := longASCII
		k := quick(func(cfg *keyring.Config) {
			cfg.Features.Devices = true
		}).RecordIPsUsing(func(*web.Request) string {
			return current
		})
		client := newApp(t, k)
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		signIn(browser(client, "Browser 1").WithIP("203.0.113.42"), "taylor@example.test", password).AssertOK()

		for _, row := range events(t, client) {
			if text(row.IP) != wantASCII {
				t.Errorf("event %s ip = %q (len %d), want %q", row.Type, text(row.IP), len(text(row.IP)), wantASCII)
			}
		}
		for _, row := range sessionRows(t, client) {
			if text(row.IP) != wantASCII {
				t.Errorf("session %s ip = %q, want %q", row.ID, text(row.IP), wantASCII)
			}
		}
		for _, row := range deviceRows(t, client) {
			if text(row.IP) != wantASCII {
				t.Errorf("device %s ip = %q, want %q", row.ID, text(row.IP), wantASCII)
			}
		}
		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 || !strings.Contains(sent[0].Text, "IP address: "+wantASCII) {
			t.Fatalf("notice missing capped IP:\n%+v", sent)
		}

		current = longUTF8
		req := web.NewRequest(httptest.NewRequest("GET", "/", nil)).WithContext(client.Context())
		got := keyring.From[user](client.Context()).RecordedIP(req)
		if got != wantUTF8 || utf8.RuneCountInString(got) != 45 {
			t.Errorf("RecordedIP(UTF-8) = %q (%d runes), want 45 runes", got, utf8.RuneCountInString(got))
		}
	})

	t.Run("CR LF and control characters are stripped", func(t *testing.T) {
		current := "  203.0.113.1\r\nBcc: evil@test\x00\x07\x1b\u202e  "
		k := quick(func(cfg *keyring.Config) {
			cfg.Features.Devices = true
		}).RecordIPsUsing(func(*web.Request) string {
			return current
		})
		client := newApp(t, k)
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		signIn(browser(client, "Browser 1").WithIP("203.0.113.42"), "taylor@example.test", password).AssertOK()

		const want = "203.0.113.1 Bcc: evil@test"
		for _, row := range events(t, client) {
			if text(row.IP) != want {
				t.Errorf("event %s ip = %q, want %q", row.Type, text(row.IP), want)
			}
		}
		sent := queuedTo(fake, "taylor@example.test")
		if len(sent) != 1 || !strings.Contains(sent[0].Text, "IP address: "+want) {
			t.Fatalf("notice did not contain sanitised IP:\n%+v", sent)
		}

		// Control/whitespace-only returns nil.
		current = "\r\n\t\x00\x07\u202e"
		req := web.NewRequest(httptest.NewRequest("GET", "/", nil)).WithContext(client.Context())
		if got := keyring.From[user](client.Context()).RecordedIP(req); got != "" {
			t.Errorf("RecordedIP(controls only) = %q, want empty", got)
		}
	})

	t.Run("RecordIPsUsing(nil) resets to default", func(t *testing.T) {
		k := quick(func(cfg *keyring.Config) {
			cfg.ClientIP = func(r *web.Request) string { return r.Header.Get("Fly-Client-IP") }
		}).RecordIPsUsing(func(*web.Request) string {
			return "198.51.100.0"
		})
		client := newApp(t, k)
		createUser(t, client, "taylor@example.test")
		kr := keyring.From[user](client.Context())

		req := web.NewRequest(httptest.NewRequest("GET", "/", nil)).WithContext(client.Context())
		req.RemoteAddr = "192.0.2.5:1234"
		req.Header.Set("Fly-Client-IP", "198.51.100.7")

		if got := kr.RecordedIP(req); got != "198.51.100.0" {
			t.Fatalf("RecordedIP before reset = %q, want 198.51.100.0", got)
		}

		kr.RecordIPsUsing(nil)

		if got := kr.RecordedIP(req); got != "198.51.100.7" {
			t.Errorf("RecordedIP after reset = %q, want 198.51.100.7", got)
		}

		signIn(browser(client, "Browser 1").WithIP("198.51.100.9").WithHeader("Fly-Client-IP", "198.51.100.7"), "taylor@example.test", password).AssertOK()
		for _, row := range events(t, client) {
			if text(row.IP) != "198.51.100.7" {
				t.Errorf("event %s ip after reset = %q, want 198.51.100.7", row.Type, text(row.IP))
			}
		}
	})
}

func TestDirectAssessAndRecordRefusalOutsideNoteRequestRespectClientIPAndRecordIPsUsing(t *testing.T) {
	parallel(t)

	k := quick(func(cfg *keyring.Config) {
		cfg.ClientIP = func(r *web.Request) string { return r.Header.Get("Fly-Client-IP") }
		cfg.SecurityLog.Refusals = 2
	}).RecordIPsUsing(func(r *web.Request) string {
		if r.Header.Get("Fly-Client-IP") == "198.51.100.99" {
			return "198.51.100.0"
		}

		return "203.0.113.0"
	}).RiskSignals(keyring.CredentialStuffing{})
	client := newApp(t, k)
	kr := keyring.From[user](client.Context())

	owner := &user{ID: createUser(t, client, "taylor@example.test")}
	now := client.Now().UTC().Truncate(time.Second)

	// Five other accounts failed from the recorded subnet 198.51.100.0.
	for i, email := range []string{"a@example.test", "b@example.test", "c@example.test", "d@example.test", "e@example.test"} {
		other := createUser(t, client, email)
		if err := db.Table("keyring_events").Insert(client.Context(), db.Values{
			"id": "01j0000000000000000000010" + itoa(int64(i)), "authenticatable_type": `App\Models\User`, "authenticatable_id": other,
			"type": "factor_failed", "severity": "warning", "ip": "198.51.100.0", "created_at": now,
		}); err != nil {
			t.Fatal(err)
		}
	}

	rawRequest := func(remoteAddr, flyIP string) *web.Request {
		req := web.NewRequest(httptest.NewRequest("POST", "/login", nil)).WithContext(client.Context())
		req.RemoteAddr = remoteAddr
		req.Header.Set("Fly-Client-IP", flyIP)

		return req
	}

	// Direct Assess outside noteRequest resolves recorded IP via Keyring.
	assessReq := rawRequest("192.0.2.5:1234", "198.51.100.99")
	risk, err := kr.Assess(kr.NewAssessment(assessReq, owner, keyring.CheckpointLogin))
	if err != nil {
		t.Fatal(err)
	}
	if !risk.Has(keyring.FindingCredentialStuffing) {
		t.Errorf("direct Assess outside noteRequest missed CredentialStuffing; findings = %+v", risk.Findings)
	}

	// Direct RecordRefusal outside noteRequest counts unnamed refusals by
	// Config.ClientIP (not RemoteAddr) while storing RecordIPsUsing's value.
	reqA := rawRequest("192.0.2.5:1234", "203.0.113.10")
	reqB := rawRequest("192.0.2.5:1234", "203.0.113.20")

	for range 3 {
		kr.RecordRefusal(reqA, keyring.Entry[user]{Type: "access_refused"}, "", 0)
	}
	// reqB shares RemoteAddr and recorded IP with reqA, but has a distinct ClientIP.
	evB := kr.RecordRefusal(reqB, keyring.Entry[user]{Type: "access_refused"}, "", 0)
	if evB == nil || evB.Type != "access_refused" {
		t.Fatalf("reqB refusal = %+v, want access_refused (separate ClientIP bucket)", evB)
	}
	if text(evB.IP) != "203.0.113.0" {
		t.Errorf("reqB stored ip = %q, want 203.0.113.0", text(evB.IP))
	}

	var refused, limited int
	for _, row := range events(t, client) {
		switch row.Type {
		case "access_refused":
			refused++
		case "refusals_limited":
			limited++
		}
	}
	if refused != 3 || limited != 1 {
		t.Errorf("direct unnamed refusals: access_refused=%d refusals_limited=%d, want 3 and 1", refused, limited)
	}

	// With RecordIPsUsing reset to nil, direct Assess falls back to Config.ClientIP.
	kr.RecordIPsUsing(nil)
	for i, email := range []string{"f@example.test", "g@example.test", "h@example.test", "i@example.test", "j@example.test"} {
		other := createUser(t, client, email)
		if err := db.Table("keyring_events").Insert(client.Context(), db.Values{
			"id": "01j0000000000000000000020" + itoa(int64(i)), "authenticatable_type": `App\Models\User`, "authenticatable_id": other,
			"type": "factor_failed", "severity": "warning", "ip": "198.51.100.99", "created_at": now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	risk, err = kr.Assess(kr.NewAssessment(assessReq, owner, keyring.CheckpointLogin))
	if err != nil {
		t.Fatal(err)
	}
	if !risk.Has(keyring.FindingCredentialStuffing) {
		t.Errorf("direct Assess with RecordIPsUsing(nil) missed ClientIP CredentialStuffing; findings = %+v", risk.Findings)
	}
}
