package keyring

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

// Who can do what to an account with which proof. The rule, as a table: no
// part of it needs a database. Port of the PHP package's
// tests/Feature/ConfirmingTest.php and tests/Feature/Sso/ProvidersTest.php.

type testMethod struct {
	factor           string
	daysAgo          *int // nil for a password nobody set from a session
	typedPasswordFor bool
}

func intPtr(n int) *int { return &n }

func boolPtr(b bool) *bool { return &b }

func strPtr(s string) *string { return &s }

// mergeMethods combines one or more method maps into a fresh map.
func mergeMethods(parts ...map[string]testMethod) map[string]testMethod {
	out := map[string]testMethod{}
	for _, part := range parts {
		maps.Copy(out, part)
	}

	return out
}

func confirmingTestConfig() Config {
	return Config{
		EstablishedAfter: 7 * 24 * time.Hour,
		SSO: SSO{
			Providers: []SSOProvider{
				{Name: "fresh", Driver: "oidc", Issuer: "https://idp.test", ClientID: "id", ClientSecret: "secret", Freshness: SSOReauthenticate},
				{Name: "never", Driver: "oidc", Issuer: "https://idp.test", ClientID: "id", ClientSecret: "secret", Freshness: SSONever},
				// One whose secret is missing, say.
				{Name: "broken", Driver: "oidc", Issuer: "https://broken.example"},
				// And one of Microsoft's tenants by its domain, which could be any.
				{Name: "tenant", Driver: "microsoft", Tenant: "acme.example", ClientID: "id", ClientSecret: "secret"},
			},
		},
		Factors: Factors{
			Passkeys:      true,
			RecoveryCodes: 8,
		},
	}
}

func keyringWith(now time.Time, cfg Config, account map[string]testMethod, lostDaysAgo *int) userKeyring {
	// Register the custom primary factor "badge" once, as DoorBadge in PHP:
	// shows possession when starting sign-in, and no confirm page can ask for it.
	primaryRegistry.Store("badge", struct{}{})

	at := func(days *int) *time.Time {
		if days == nil {
			return nil
		}
		t := now.Add(-time.Duration(*days) * 24 * time.Hour)

		return &t
	}

	ssoAliases := map[string]bool{
		"never": true, "gone": true, "fresh": true, "renamed": true, "broken": true, "maybe": true,
	}

	var stored []authenticator
	var all []authenticator

	// Sort names for deterministic ordering before offerOrder.
	names := make([]string, 0, len(account))
	for name := range account {
		names = append(names, name)
	}
	slices.Sort(names)

	var change *signInChangeRow
	var passwordSetAt *time.Time
	if pw, ok := account["password"]; ok {
		passwordSetAt = at(pw.daysAgo)
	}
	lostAt := at(lostDaysAgo)
	if lostAt != nil || passwordSetAt != nil {
		change = &signInChangeRow{ChangedAt: lostAt, PasswordSetAt: passwordSetAt}
	}

	if _, hasPassword := account["password"]; hasPassword {
		all = append(all, authenticator{
			ID:        "password",
			Factor:    "password",
			Name:      "Password",
			CreatedAt: passwordSetAt,
			virtual:   true,
		})
	}

	for _, name := range names {
		if name == "password" {
			continue
		}
		m := account[name]
		factor := m.factor
		if ssoAliases[factor] {
			factor = "sso"
		}
		var issuer string
		switch m.factor {
		case "fresh", "never", "renamed":
			issuer = "https://idp.test"
		case "maybe":
			issuer = "https://login.microsoftonline.com/11111111-1111-1111-1111-111111111111/v2.0"
		default:
			issuer = "https://" + m.factor + ".example"
		}
		metaMap := map[string]any{
			"provider": m.factor,
			"issuer":   issuer,
		}
		if !m.typedPasswordFor {
			metaMap["added_without_password"] = true
		}
		metaBytes, _ := json.Marshal(metaMap)
		metaStr := string(metaBytes)

		a := authenticator{
			ID:        name,
			Factor:    factor,
			Name:      name,
			Meta:      &metaStr,
			CreatedAt: at(m.daysAgo),
		}

		switch factor {
		case "passkey":
			a.isKey = true
			a.verifiesUser = true
		case "totp":
			// standard
		case "recovery":
			a.remaining = 1
		case "sso":
			a.ssoProvider = cfg.SSO.nameOf(m.factor, &issuer, false)
			a.ssoMayHaveProvider = cfg.SSO.nameOf(m.factor, &issuer, true) != ""
			// Build freshness only when the resolved provider is buildable
			// (matching PHP's SingleSignOn::freshnessOf()).
			if a.ssoProvider != "" {
				if p, ok := cfg.SSO.configured(a.ssoProvider); ok && p.ClientID != "" && p.ClientSecret != "" {
					a.freshness = p.Freshness
				}
			}
		case "badge":
			a.proves = []string{possession}
		default:
			// Dropped / unregistered factor.
			a.unknown = true
		}

		stored = append(stored, a)
		if !a.unknown {
			all = append(all, a)
		}
	}

	return userKeyring{
		cfg:    cfg,
		all:    offerOrder(all),
		stored: stored,
		change: change,
		now:    now,
	}
}

func provedWith(u userKeyring, names []string) []verification {
	now := u.now.Unix()
	out := make([]verification, 0, len(names))
	for _, name := range names {
		replaced := strings.HasSuffix(name, "*")
		id := strings.TrimSuffix(name, "*")
		var found *authenticator
		for i := range u.all {
			a := &u.all[i]
			if (a.virtual && id == "password") || (!a.virtual && a.ID == id) {
				found = a

				break
			}
		}
		if found == nil {
			panic("provedWith: unknown authenticator " + name)
		}
		v := found.wouldProve(now)
		// Match PHP's Verification::of($authenticator): a proof recorded
		// earlier keeps the factor's categories even if the provider can't
		// be built now (unlike UserKeyring::wouldProve()).
		if found.Factor == "sso" {
			v.Categories = found.baseCategories()
			v.AuthenticatedAt = nil
		}
		if metaValue(found.Meta, "provider") == "never" {
			v.AuthenticatedAt = new(int64)
			*v.AuthenticatedAt = unknownProvedAt
		}
		if replaced {
			v.OfReplacedCodes = true
		}
		out = append(out, v)
	}

	return out
}

func confirmingTestCases() []struct {
	name        string
	account     map[string]testMethod
	proved      []string
	mayChange   bool
	mayTakeAway bool
	lost        *int
	reachesTwo  *bool
} {
	password := map[string]testMethod{"password": {"password", nil, true}}
	work := map[string]testMethod{"work": {"fresh", intPtr(30), true}}
	app := map[string]testMethod{"app": {"totp", intPtr(30), true}}
	two := mergeMethods(password, app)
	vouched := mergeMethods(password, map[string]testMethod{"app": {"totp", intPtr(1), true}})
	unvouched := mergeMethods(password, map[string]testMethod{"new": {"totp", intPtr(1), false}})
	linked := mergeMethods(work, map[string]testMethod{"new": {"totp", intPtr(1), false}})
	key := mergeMethods(two, map[string]testMethod{"new": {"passkey", intPtr(1), false}})
	settled := mergeMethods(two, map[string]testMethod{"new": {"passkey", intPtr(8), false}})
	keys := map[string]testMethod{"old": {"passkey", intPtr(30), true}, "new": {"passkey", intPtr(1), false}}
	never := map[string]testMethod{"github": {"never", intPtr(30), true}}
	young := map[string]testMethod{"work": {"fresh", intPtr(2), false}, "new": {"totp", intPtr(1), false}}
	began := map[string]testMethod{"github": {"never", intPtr(2), false}, "new": {"passkey", intPtr(1), false}}
	left := map[string]testMethod{"new": {"passkey", intPtr(3), false}}
	given := mergeMethods(map[string]testMethod{"password": {"password", intPtr(2), true}}, left)
	second := map[string]testMethod{"password": {"password", intPtr(2), true}, "new": {"passkey", intPtr(2), false}}
	badge := mergeMethods(password, map[string]testMethod{"badge": {"badge", intPtr(30), true}})

	return []struct {
		name        string
		account     map[string]testMethod
		proved      []string
		mayChange   bool
		mayTakeAway bool
		lost        *int
		reachesTwo  *bool
	}{
		{"a password, proved", password, []string{"password"}, true, true, nil, nil},
		{"a password, and nothing proved", password, nil, false, false, nil, nil},

		{"two factors, both", two, []string{"password", "app"}, true, true, nil, nil},
		{"two factors, the password alone", two, []string{"password"}, false, false, nil, nil},
		{"two factors, the app alone", two, []string{"app"}, false, false, nil, nil},

		{"vouched for, both", vouched, []string{"password", "app"}, true, true, nil, nil},
		{"vouched for, the password alone", vouched, []string{"password"}, false, false, nil, nil},

		{"a password and a new app, the password alone", unvouched, []string{"password"}, false, true, nil, nil},
		{"a password and a new app, the app alone", unvouched, []string{"new"}, false, false, nil, nil},
		{"a password and a new app, both", unvouched, []string{"password", "new"}, true, true, nil, nil},

		{"a provider and a new app, the provider", linked, []string{"work"}, false, true, nil, nil},
		{"a provider and a new app, the app alone", linked, []string{"new"}, false, false, nil, nil},
		{"a provider and a new app, both", linked, []string{"work", "new"}, true, true, nil, nil},

		{"two factors and a new key, the key alone", key, []string{"new"}, false, false, nil, nil},
		{"two factors and a new key, the key and the password", key, []string{"password", "new"}, false, false, nil, nil},
		{"two factors and a new key, the two", key, []string{"password", "app"}, true, true, nil, nil},

		{"two factors and a key of last week, the two", settled, []string{"password", "app"}, true, true, nil, nil},
		{"two factors and a key of last week, one of the two", settled, []string{"password"}, false, false, nil, nil},
		{"two factors and a key of last week, the key", settled, []string{"new"}, true, true, nil, nil},

		{"a key and a new one, the old", keys, []string{"old"}, true, true, nil, nil},
		{"a key and a new one, the new", keys, []string{"new"}, false, false, nil, nil},

		{"a provider that never says when, by itself", never, []string{"github"}, false, true, nil, nil},
		{"a provider that never says when, and an app", mergeMethods(never, app), []string{"github", "app"}, true, true, nil, nil},
		{"a provider that never says when, and the app alone", mergeMethods(never, app), []string{"app"}, true, true, nil, nil},

		{"a new account and a newer app, what it began with", young, []string{"work"}, false, true, nil, nil},
		{"a new account and a newer app, the app", young, []string{"new"}, false, false, nil, nil},
		{"a new account and a newer app, both", young, []string{"work", "new"}, true, true, nil, nil},
		{"a new account that began with what can't confirm, what was added", began, []string{"new"}, false, false, nil, nil},
		{"a new account that began with what can't confirm, that", began, []string{"github"}, false, true, nil, nil},

		{"only what was new beside what is gone", left, []string{"new"}, false, false, intPtr(2), nil},
		{"only what came after what is gone", left, []string{"new"}, true, true, intPtr(4), nil},
		{"a password, and what was new beside what is gone", mergeMethods(password, left), []string{"password"}, false, true, intPtr(2), nil},
		{"a password that support set, that", given, []string{"password"}, false, true, intPtr(2), nil},
		{"a password that support set, what was new beside the one before", given, []string{"new"}, false, false, intPtr(2), nil},
		{"a password that support set beside an old app, both", mergeMethods(given, app), []string{"password", "app"}, true, true, intPtr(2), boolPtr(true)},
		{"a password that support set beside an old app, what was new", mergeMethods(given, app), []string{"new"}, false, false, intPtr(2), nil},
		{"a password that support set, what somebody added that second", second, []string{"new"}, false, false, intPtr(2), nil},
		{"a password that support set in the second that somebody added something", second, []string{"password"}, false, true, intPtr(2), nil},
		{"something else that support gave them", map[string]testMethod{"given": {"passkey", intPtr(2), false}}, []string{"given"}, true, true, intPtr(2), boolPtr(true)},
		{"what was there for longer than that", mergeMethods(map[string]testMethod{"old": {"passkey", intPtr(30), true}}, left), []string{"old"}, true, true, intPtr(2), nil},

		{"a provider that's gone and a password of this week, the password", map[string]testMethod{"work": {"gone", intPtr(30), true}, "password": {"password", intPtr(6), false}}, []string{"password"}, true, true, nil, nil},
		{"a provider that's gone and a password of this week, what came after", map[string]testMethod{"work": {"gone", intPtr(30), true}, "password": {"password", intPtr(6), false}, "new": {"passkey", intPtr(1), false}}, []string{"new"}, false, false, nil, nil},

		{"two factors and new codes, the password and a code", mergeMethods(two, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), []string{"password", "codes"}, true, true, nil, nil},
		{"two factors and new codes, a code alone", mergeMethods(two, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), []string{"codes"}, false, false, nil, nil},
		{"a provider that never says when, an app and new codes, a code alone", mergeMethods(never, app, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), []string{"codes"}, false, false, nil, nil},

		{"new codes, and one of the set before", mergeMethods(never, app, map[string]testMethod{"codes": {"recovery", intPtr(0), true}}), []string{"github", "codes*"}, true, true, nil, boolPtr(true)},
		{"new codes, and one of those", mergeMethods(never, app, map[string]testMethod{"codes": {"recovery", intPtr(0), true}}), []string{"github", "codes"}, false, true, nil, nil},

		{"a provider under another name, that", mergeMethods(map[string]testMethod{"work": {"renamed", intPtr(30), true}}, left), []string{"work"}, false, true, nil, nil},
		{"a provider under another name, what came after", mergeMethods(map[string]testMethod{"work": {"renamed", intPtr(30), true}}, left), []string{"new"}, false, false, nil, nil},
		{"a provider that can't be built, that", mergeMethods(map[string]testMethod{"work": {"broken", intPtr(30), true}}, left), []string{"work"}, false, true, nil, nil},
		{"a provider that can't be built, and nothing proved", mergeMethods(map[string]testMethod{"work": {"broken", intPtr(30), true}}, left), nil, false, false, nil, nil},
		{"a provider that nobody can say is there, what came after", mergeMethods(map[string]testMethod{"work": {"maybe", intPtr(30), true}}, left), []string{"new"}, false, false, nil, nil},
		{"a provider that can't be built, what came after", mergeMethods(map[string]testMethod{"work": {"broken", intPtr(30), true}}, left), []string{"new"}, false, false, nil, nil},

		{"a factor the app dropped, and the password", mergeMethods(password, map[string]testMethod{"gone": {"dropped", intPtr(1), false}}), []string{"password"}, false, true, nil, nil},
		{"a factor the app dropped, and nothing proved", mergeMethods(password, map[string]testMethod{"gone": {"dropped", intPtr(1), false}}), nil, false, false, nil, nil},
		{"a factor the app dropped long ago, and two others", mergeMethods(two, map[string]testMethod{"gone": {"dropped", intPtr(30), true}}), []string{"password", "app"}, false, true, nil, nil},

		{"a way in that no page can ask for, and the password", badge, []string{"password"}, true, true, nil, nil},
		{"a way in that no page can ask for, and nothing proved", badge, nil, false, false, nil, nil},
		{"a way in that no page can ask for beside a new app, the password alone", mergeMethods(badge, map[string]testMethod{"new": {"totp", intPtr(1), false}}), []string{"password"}, false, true, nil, nil},

		{"an administrator with two factors", two, []string{"password", "app"}, true, true, nil, boolPtr(true)},
		{"an administrator with a passkey", map[string]testMethod{"old": {"passkey", intPtr(30), true}}, []string{"old"}, true, true, nil, boolPtr(true)},
		{"an administrator with a new app beside a provider", mergeMethods(linked, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), []string{"work", "new"}, true, true, nil, boolPtr(false)},
		{"an administrator with one of its recovery codes", mergeMethods(linked, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), []string{"work", "codes"}, false, true, nil, boolPtr(false)},
		{"an administrator with an old recovery code", mergeMethods(two, map[string]testMethod{"codes": {"recovery", intPtr(30), true}}), []string{"password", "codes"}, true, true, nil, boolPtr(true)},
	}
}

func TestConfirmingKnowsWhatAProofIsGoodFor(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cfg := confirmingTestConfig()

	for _, c := range confirmingTestCases() {
		t.Run(c.name, func(t *testing.T) {
			u := keyringWith(now, cfg, c.account, c.lost)
			conf := confirming{u}
			policy := u.reachable(aal2().ifEnrolled())
			verifications := provedWith(u, c.proved)
			recent := conf.requirement(policy, true, nil)
			ever := conf.requirement(policy, false, nil)

			checksEvery := len(u.unregistered()) == 0
			gotChange := checksEvery && conf.isMet(recent, verifications, confirmsChange)
			gotTakeAway := conf.isMet(recent, verifications, confirmsTakeAway) || conf.isMet(ever, verifications, confirmsTakeAway)

			if gotChange != c.mayChange {
				t.Errorf("mayChange = %v, want %v (recent=%+v)", gotChange, c.mayChange, recent)
			}
			if gotTakeAway != c.mayTakeAway {
				t.Errorf("mayTakeAway = %v, want %v (recent=%+v, ever=%+v)", gotTakeAway, c.mayTakeAway, recent, ever)
			}
			if checksEvery {
				hasOptions := len(conf.options(recent, verifications, confirmsChange)) > 0
				wantOptions := !c.mayChange && conf.isPossible(recent, confirmsChange, nil)
				if hasOptions != wantOptions {
					t.Errorf("options non-empty = %v, want %v", hasOptions, wantOptions)
				}
			}
			if c.reachesTwo != nil {
				gotTwo := conf.isMet(aal2(), verifications, confirmsLevel)
				if gotTwo != *c.reachesTwo {
					t.Errorf("reachesTwo = %v, want %v", gotTwo, *c.reachesTwo)
				}
			}
		})
	}
}

func TestConfirmingOffersWhatGetsThemThere(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cfg := confirmingTestConfig()

	for _, c := range confirmingTestCases() {
		t.Run(c.name, func(t *testing.T) {
			u := keyringWith(now, cfg, c.account, nil)
			conf := confirming{u}

			for _, mode := range []struct {
				kind     confirmsKind
				recently bool
			}{
				{confirmsChange, true},
				{confirmsTakeAway, true},
				{confirmsTakeAway, false},
			} {
				req := conf.requirement(u.reachable(aal2().ifEnrolled()), mode.recently, nil)
				var proved []verification
				for {
					opts := conf.options(req, proved, mode.kind)
					if len(opts) == 0 {
						break
					}
					nextID := opts[0].ID
					if opts[0].virtual {
						nextID = "password"
					}
					proved = append(proved, provedWith(u, []string{nextID})[0])
					if len(proved) >= 5 {
						t.Fatalf("mode %+v looped past 5 proofs: %+v", mode, proved)
					}
				}
				if got, want := conf.isMet(req, proved, mode.kind), conf.isPossible(req, confirmsChange, nil); got != want {
					t.Errorf("mode %+v: isMet = %v, isPossible = %v", mode, got, want)
				}
			}
		})
	}
}

func TestConfirmingAsksForNoKeyInParticularUnlessThePolicyDoes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cfg := confirmingTestConfig()
	u := keyringWith(now, cfg, map[string]testMethod{
		"bound":  {"passkey", intPtr(30), true},
		"synced": {"passkey", intPtr(30), true},
	}, nil)
	for i := range u.all {
		switch u.all[i].ID {
		case "synced":
			meta := `{"backup_eligible":true}`
			u.all[i].Meta = &meta
		case "bound":
			meta := `{"backup_eligible":false}`
			u.all[i].Meta = &meta
		}
	}
	conf := confirming{u}
	synced := provedWith(u, []string{"synced"})

	if !conf.isMet(conf.requirement(u.reachable(aal2().ifEnrolled()), true, nil), synced, confirmsChange) {
		t.Error("synced passkey did not meet default confirming requirement")
	}
	if conf.isMet(conf.requirement(aal2().deviceBound(), true, nil), synced, confirmsChange) {
		t.Error("synced passkey met device-bound confirming requirement")
	}
}

func TestGoesWithResetKeepsWhatWouldRestOnSomethingNewApart(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	password := map[string]testMethod{"password": {"password", nil, true}}
	app := map[string]testMethod{"app": {"totp", intPtr(30), true}}
	two := mergeMethods(password, app)
	vouched := mergeMethods(password, map[string]testMethod{"app": {"totp", intPtr(1), true}})
	key := mergeMethods(two, map[string]testMethod{"new": {"passkey", intPtr(1), false}})

	cases := []struct {
		name    string
		account map[string]testMethod
		goes    []string
	}{
		{"the second factor of this week, with its codes", mergeMethods(vouched, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), []string{"app", "codes"}},
		{"a passkey of this week", mergeMethods(password, map[string]testMethod{"new": {"passkey", intPtr(1), true}}), []string{"new"}},
		{"a passkey beside an older one, as it signs in by itself", key, []string{"new"}},
		{"no other second factor beside an older one", mergeMethods(two, map[string]testMethod{"new": {"totp", intPtr(1), false}, "codes": {"recovery", intPtr(1), true}}), nil},
		{"what's new of a factor the app dropped", mergeMethods(two, map[string]testMethod{"gone": {"dropped", intPtr(1), false}}), []string{"gone"}},
		{"nothing older of one", mergeMethods(two, map[string]testMethod{"gone": {"dropped", intPtr(30), true}}), nil},
		{"nothing older", mergeMethods(two, map[string]testMethod{"codes": {"recovery", intPtr(30), true}}), nil},
		{"new codes stay with an older factor", mergeMethods(two, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), nil},
		{"a provider, which goes by itself", mergeMethods(password, map[string]testMethod{"work": {"fresh", intPtr(1), true}}), nil},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := confirmingTestConfig()
			got := keyringWith(now, cfg, c.account, nil).goesWithReset(time.Hour)
			var ids []string
			for _, a := range got {
				ids = append(ids, a.ID)
			}
			slices.Sort(ids)
			if !slices.Equal(ids, c.goes) {
				t.Errorf("goesWithReset = %v, want %v", ids, c.goes)
			}

			cfg.EstablishedAfter = 0
			if none := keyringWith(now, cfg, c.account, nil).goesWithReset(time.Hour); len(none) != 0 {
				t.Errorf("with EstablishedAfter=0, goesWithReset = %+v, want empty", none)
			}
		})
	}
}

func TestWouldRestOnNew(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cfg := confirmingTestConfig()
	password := map[string]testMethod{"password": {"password", nil, true}}
	app := map[string]testMethod{"app": {"totp", intPtr(30), true}}
	two := mergeMethods(password, app)
	key := mergeMethods(two, map[string]testMethod{"new": {"passkey", intPtr(1), false}})
	settled := mergeMethods(two, map[string]testMethod{"new": {"passkey", intPtr(8), false}})
	keys := map[string]testMethod{"old": {"passkey", intPtr(30), true}, "new": {"passkey", intPtr(1), false}}

	cases := []struct {
		name    string
		account map[string]testMethod
		lost    string
		held    bool
	}{
		{"the only way in", keys, "old", true},
		{"the only second factor", key, "app", true},
		{"one of two that count", settled, "app", false},
		{"the last second factor, with nothing new", two, "app", false},
		{"the password, beside a new key", mergeMethods(password, map[string]testMethod{"new": {"passkey", intPtr(1), false}}), "password", true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := keyringWith(now, cfg, c.account, nil)
			var left userKeyring
			if c.lost == "password" {
				left = u.withoutPassword()
			} else {
				found, ok := u.find(c.lost)
				if !ok {
					t.Fatalf("missing %q", c.lost)
				}
				left = u.without(found)
			}
			if got := u.wouldRestOnNew(left, false); got != c.held {
				t.Errorf("wouldRestOnNew = %v, want %v", got, c.held)
			}
		})
	}
}

func TestCountsOnAndRestsOnWhatItBeganWith(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cfg := confirmingTestConfig()
	password := map[string]testMethod{"password": {"password", nil, true}}
	work := map[string]testMethod{"work": {"fresh", intPtr(30), true}}
	app := map[string]testMethod{"app": {"totp", intPtr(30), true}}
	two := mergeMethods(password, app)
	left := map[string]testMethod{"new": {"passkey", intPtr(3), false}}
	given := mergeMethods(map[string]testMethod{"password": {"password", intPtr(2), true}}, left)
	young := map[string]testMethod{"work": {"fresh", intPtr(2), false}, "new": {"totp", intPtr(1), false}}

	cases := []struct {
		name        string
		account     map[string]testMethod
		lost        *int
		goes        string
		isLoss      bool
		saysWhatsNw bool
	}{
		{"a provider", mergeMethods(work, left), nil, "work", true, true},
		{"a provider that can't be built", mergeMethods(map[string]testMethod{"work": {"broken", intPtr(30), true}}, left), nil, "work", true, true},
		{"a provider that nobody can say is there", mergeMethods(map[string]testMethod{"work": {"maybe", intPtr(30), true}}, left), nil, "work", true, true},
		{"a provider the app dropped", mergeMethods(map[string]testMethod{"work": {"gone", intPtr(30), true}}, left), nil, "work", false, false},
		{"something new", mergeMethods(work, left), nil, "new", false, false},
		{"an app beside an old password", two, nil, "app", true, true},
		{"an app beside a password that support set", mergeMethods(given, app), intPtr(2), "app", true, false},
		{"that password", mergeMethods(given, app), intPtr(2), "password", true, true},
		{"the codes of a new account with a provider", mergeMethods(young, map[string]testMethod{"codes": {"recovery", intPtr(1), true}}), nil, "codes", true, false},
		{"a provider beside a password of this week", mergeMethods(work, map[string]testMethod{"password": {"password", intPtr(1), false}}), nil, "work", true, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u := keyringWith(now, cfg, c.account, c.lost)
			var gone authenticator
			for _, a := range u.all {
				if (a.virtual && c.goes == "password") || (!a.virtual && a.ID == c.goes) {
					gone = a

					break
				}
			}
			isLoss := u.countsOn(gone)
			saysWhatsNew := isLoss && !u.restsOnWhatItBeganWith(gone)
			if isLoss != c.isLoss {
				t.Errorf("countsOn = %v, want %v", isLoss, c.isLoss)
			}
			if saysWhatsNew != c.saysWhatsNw {
				t.Errorf("isLoss && !restsOnWhatItBeganWith = %v, want %v", saysWhatsNew, c.saysWhatsNw)
			}
		})
	}
}

func TestTakesCurrentPassword(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	cfg := confirmingTestConfig()
	password := map[string]testMethod{"password": {"password", nil, true}}
	work := map[string]testMethod{"work": {"fresh", intPtr(30), true}}

	cases := []struct {
		name    string
		account map[string]testMethod
		takes   bool
	}{
		{"one nobody set from a session", password, true},
		{"one of this week beside an older provider", mergeMethods(work, map[string]testMethod{"password": {"password", intPtr(1), false}}), false},
		{"one of last week", mergeMethods(work, map[string]testMethod{"password": {"password", intPtr(8), false}}), true},
		{"the only one there is", map[string]testMethod{"work": {"gone", intPtr(30), true}, "password": {"password", intPtr(6), false}}, true},
		{"none", work, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := keyringWith(now, cfg, c.account, nil).takesCurrentPassword(); got != c.takes {
				t.Errorf("takesCurrentPassword = %v, want %v", got, c.takes)
			}
		})
	}
}

func TestSSONameOfFindsByNameOrIssuer(t *testing.T) {
	t.Parallel()

	const contosoID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	contoso := "https://login.microsoftonline.com/" + contosoID + "/v2.0"
	another := "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
	personal := "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"

	oidc := func(name, issuer string) SSOProvider {
		return SSOProvider{Name: name, Driver: "oidc", Issuer: issuer}
	}
	ms := func(name, tenant string) SSOProvider {
		return SSOProvider{Name: name, Driver: "microsoft", Tenant: tenant}
	}

	cases := []struct {
		name      string
		providers []SSOProvider
		stored    string
		issuer    *string
		is        string
		mayBe     string
	}{
		{"its own name", []SSOProvider{oidc("work", "https://a.test"), oidc("same", "https://a.test")}, "same", strPtr("https://a.test"), "same", "same"},
		{"renamed", []SSOProvider{oidc("work", "https://a.test")}, "old", strPtr("https://a.test"), "work", "work"},
		{"renamed, and the name is another one's", []SSOProvider{oidc("old", "https://b.test"), oidc("work", "https://a.test")}, "old", strPtr("https://a.test"), "work", "work"},
		{"the name is another one's, and it's nowhere", []SSOProvider{oidc("old", "https://b.test")}, "old", strPtr("https://a.test"), "", "old"},
		{"dropped", []SSOProvider{oidc("work", "https://b.test")}, "old", strPtr("https://a.test"), "", ""},
		{"google and github, whatever they're called", []SSOProvider{{Name: "g", Driver: "google"}, {Name: "h", Driver: "github"}}, "old", strPtr(githubIssuer), "h", "h"},
		{"a driver of the app's", []SSOProvider{{Name: "own", Driver: "own"}, oidc("work", "https://a.test")}, "own", strPtr("https://a.test"), "own", "own"},
		{"a driver of the app's under another name", []SSOProvider{{Name: "own", Driver: "own"}}, "old", strPtr("https://a.test"), "", ""},
		{"a link from before issuers were kept", []SSOProvider{oidc("work", "https://a.test")}, "work", nil, "work", "work"},

		{"a tenant by its ID, in capitals", []SSOProvider{ms("now", strings.ToUpper(contosoID))}, "old", strPtr(contoso), "now", "now"},
		{"another tenant", []SSOProvider{ms("now", contosoID)}, "old", strPtr(another), "", ""},
		{"any tenant", []SSOProvider{ms("now", "common")}, "old", strPtr(another), "now", "now"},
		{"a personal account, for organisations", []SSOProvider{ms("now", "organizations")}, "old", strPtr(personal), "", ""},
		{"an organisation, for personal accounts", []SSOProvider{ms("now", "consumers")}, "old", strPtr(contoso), "", ""},
		{"what isn't a tenant", []SSOProvider{ms("now", "common")}, "old", strPtr("https://login.microsoftonline.com/common/v2.0"), "", ""},
		{"a tenant by its domain", []SSOProvider{ms("now", "contoso.example")}, "old", strPtr(contoso), "", "now"},
		{"a tenant by its domain, under its own name", []SSOProvider{ms("now", "contoso.example")}, "now", strPtr(contoso), "now", "now"},
		{"a tenant by its domain, beside one that's certain", []SSOProvider{ms("now", "contoso.example"), ms("by-id", contosoID)}, "old", strPtr(contoso), "by-id", "by-id"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := SSO{Providers: c.providers}
			if got := s.nameOf(c.stored, c.issuer, false); got != c.is {
				t.Errorf("nameOf(maybe=false) = %q, want %q", got, c.is)
			}
			if got := s.nameOf(c.stored, c.issuer, true); got != c.mayBe {
				t.Errorf("nameOf(maybe=true) = %q, want %q", got, c.mayBe)
			}
		})
	}
}
