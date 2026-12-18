package keyring

import (
	"slices"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// settled is a session that proved these just now, with the default
// limits.
func settled(now int64, verifications ...verification) proved {
	cfg := Config{Sessions: Sessions{Idle: 2 * time.Hour, Absolute: 30 * 24 * time.Hour}}
	cfg.Sessions.Levels.AAL2 = LevelLimits{Idle: time.Hour, Absolute: 24 * time.Hour}

	return proved{all: verifications, lapsed: map[string]int64{}, now: now, cfg: cfg}
}

func TestARecoveryCodeAloneNeverReachesAAL1(t *testing.T) {
	t.Parallel()

	type assurance = RequireAssurance[struct{ authenticatable }]
	recovery := verification{Factor: "recovery", Authenticator: new("codes"), Categories: []string{possession}, At: 100}
	password := verification{Factor: "password", Categories: []string{knowledge}, At: 100}

	level, aal1, err := assurance{Level: AAL1}.asks()
	if err != nil {
		t.Fatal(err)
	}
	if reached(settled(100, recovery), level, aal1) {
		t.Error("a recovery code alone reaches AAL1")
	}
	if !reached(settled(100, password), level, aal1) {
		t.Error("a password doesn't reach AAL1")
	}

	// Beside another factor it counts toward AAL2.
	level, aal2, err := assurance{}.asks()
	if err != nil {
		t.Fatal(err)
	}
	if !reached(settled(100, password, recovery), level, aal2) {
		t.Error("a password and a recovery code don't reach AAL2")
	}
}

func TestAskingMoreOfTheLevelTakesAKeyThatWasProved(t *testing.T) {
	t.Parallel()

	type assurance = RequireAssurance[struct{ authenticatable }]
	password := verification{Factor: "password", Categories: []string{knowledge}, At: 100}
	totp := verification{Factor: "totp", Authenticator: new("app"), Categories: []string{possession}, At: 100}
	key := verification{Factor: "security-key", Authenticator: new("key"), Categories: []string{possession}, PhishingResistant: true, DeviceBound: true, At: 100}

	for _, c := range []struct {
		asked   assurance
		proved  []verification
		reaches bool
	}{
		{assurance{}, []verification{password, totp}, true},
		{assurance{DeviceBound: true}, []verification{password, totp}, false},
		{assurance{PhishingResistant: true}, []verification{password, totp}, false},
		{assurance{DeviceBound: true}, []verification{password, key}, true},
		{assurance{PhishingResistant: true}, []verification{password, key}, true},
	} {
		level, required, err := c.asked.asks()
		if err != nil {
			t.Fatal(err)
		}
		if got := reached(settled(100, c.proved...), level, required); got != c.reaches {
			t.Errorf("%+v with %v reaches %v, want %v", c.asked, c.proved, got, c.reaches)
		}
	}

	if _, _, err := (assurance{Level: 4}).asks(); err == nil {
		t.Error("AAL4 is asked for")
	}
}

func TestEachLevelLapsesOnItsOwnClock(t *testing.T) {
	t.Parallel()

	password := verification{Factor: "password", Categories: []string{knowledge}, At: 0}
	totp := verification{Factor: "totp", Authenticator: new("app"), Categories: []string{possession}, At: 0}

	now := int64(10 * 3600)
	session := settled(now, password, totp)
	// Ten hours on, within AAL2's 24 and the session's 30 days.
	if got := session.level(0); got != 2 {
		t.Errorf("ten hours on the session is at AAL%d, want AAL2", got)
	}

	// Past AAL2's 24 hours, AAL1 still holds.
	session.now = 25 * 3600
	if got := session.level(0); got != 1 {
		t.Errorf("a day on the session is at AAL%d, want AAL1", got)
	}

	// Lapsed by inactivity, what was proved before stops counting toward
	// AAL2 and up, and one factor since can't bring it back.
	session = settled(now, password, totp, verification{Factor: "password", Categories: []string{knowledge}, At: now})
	session.lapsed = map[string]int64{"2": now, "3": now}
	if got := session.level(0); got != 1 {
		t.Errorf("lapsed, the session is at AAL%d, want AAL1", got)
	}

	// Since a moment, only what was proved from then counts.
	session = settled(now, password, totp)
	if got := session.level(1); got != 0 {
		t.Errorf("from a second after everything was proved, the session is at AAL%d, want none", got)
	}
}

func TestAFreshVerificationAsksForWhatTheAccountCountsOn(t *testing.T) {
	t.Parallel()

	now := time.Now()
	cfg := Config{EstablishedAfter: 7 * 24 * time.Hour}
	password := authenticator{ID: "password", Factor: "password", Name: "Password", virtual: true}
	added := now.AddDate(0, 0, -30)
	totp := authenticator{ID: "app", Factor: "totp", CreatedAt: &added}
	recovery := authenticator{ID: "codes", Factor: "recovery", CreatedAt: &added}
	policy := aal2().ifEnrolled()

	// A password alone is what a password-only account gives, never a
	// recovery code.
	u := userKeyring{cfg: cfg, now: now, all: []authenticator{password}}
	alone := (confirming{u}).requirement(policy, true, nil)
	if alone.Factors != 1 || len(alone.Categories) != 0 || alone.AcceptsRecoveryCodes || !alone.Fresh {
		t.Errorf("for a password alone a fresh verification asks %+v", alone)
	}

	// Both factors for a user with two, a recovery code taken for the app.
	u = userKeyring{cfg: cfg, now: now, all: []authenticator{password, totp, recovery}}
	both := (confirming{u}).requirement(policy, true, nil)
	if both.Factors != 2 || !slices.Equal(both.Categories, []string{possession}) || !both.AcceptsRecoveryCodes || !both.Fresh {
		t.Errorf("for a password and an app a fresh verification asks %+v", both)
	}

	// An app alone, without a password: something the user has, never
	// offering the codes alone, and a new set of codes isn't enough.
	newCodes := authenticator{ID: "codes", Factor: "recovery", CreatedAt: &now}
	u = userKeyring{cfg: cfg, now: now, all: []authenticator{totp, newCodes}}
	app := (confirming{u}).requirement(policy, true, nil)
	if app.Factors != 1 || !slices.Equal(app.Categories, []string{possession}) || app.AcceptsRecoveryCodes {
		t.Errorf("for an app alone a fresh verification asks %+v", app)
	}
	codes := verification{Factor: "recovery", Authenticator: new("codes"), Categories: []string{possession}, At: 1}
	if (confirming{u}).isMet(app, settled(1, codes).provedSince(0), confirmsChange) {
		t.Error("a new recovery code alone is a fresh verification")
	}
	if opts := (confirming{u}).options(app, nil, confirmsChange); len(opts) != 1 || opts[0].ID != "app" {
		t.Errorf("options for app alone offered %+v, want only app", opts)
	}

	// With a level, its requirement too.
	u = userKeyring{cfg: cfg, now: now, all: []authenticator{password, totp}}
	aal2Req := aal2()
	if leveled := (confirming{u}).requirement(policy, true, &aal2Req); leveled.Factors != 2 {
		t.Errorf("at AAL2 a fresh verification asks %+v", leveled)
	}
}

func TestTheConfirmPageOffersWhatBringsTheConfirmCloser(t *testing.T) {
	t.Parallel()

	now := time.Now()
	password := authenticator{ID: "password", Factor: "password", virtual: true}
	totp := authenticator{ID: "app", Factor: "totp"}
	recovery := authenticator{ID: "codes", Factor: "recovery", remaining: 8}
	all := []authenticator{password, recovery, totp}

	ids := func(offered []authenticator) []string {
		var got []string
		for _, a := range offered {
			got = append(got, a.ID)
		}

		return got
	}

	// The app first, then the password; recovery codes can't finish it
	// alone, beside the password still to come.
	u := userKeyring{now: now, all: all}
	if got := ids(u.usefulFor(aal2(), nil, purposeConfirm)); !slices.Equal(got, []string{"app", "password", "codes"}) {
		t.Errorf("for AAL2 the page offers %v", got)
	}
	// The password proved, the app or a code stands in for it.
	proved := []verification{password.wouldProve(1)}
	if got := ids(u.usefulFor(aal2(), proved, purposeConfirm)); !slices.Equal(got, []string{"app", "codes"}) {
		t.Errorf("after the password the page offers %v", got)
	}
	// A set that's used up proves nothing, so it isn't offered.
	spent := recovery
	spent.remaining = 0
	uSpent := userKeyring{now: now, all: []authenticator{password, spent, totp}}
	if got := ids(uSpent.usefulFor(aal2(), proved, purposeConfirm)); !slices.Equal(got, []string{"app"}) {
		t.Errorf("with the codes used up the page offers %v", got)
	}
	// A confirm that takes no codes never offers them.
	if got := ids(u.usefulFor(aal2().withoutRecoveryCodes(), proved, purposeConfirm)); !slices.Equal(got, []string{"app"}) {
		t.Errorf("without codes the page offers %v", got)
	}
	// The user's default first.
	defaulted := password
	defaulted.IsDefault = true
	uDefault := userKeyring{now: now, all: []authenticator{defaulted, totp}}
	if got := ids(uDefault.usefulFor(aal2(), nil, purposeConfirm)); !slices.Equal(got, []string{"password", "app"}) {
		t.Errorf("with the password the default the page offers %v", got)
	}
}

func TestTheStricterOfTwoRequirementsAsksForBoth(t *testing.T) {
	t.Parallel()

	stricter := aal1().withoutRecoveryCodes().atLeast(aal2().freshlyProved())

	if stricter.Factors != 2 || !slices.Equal(stricter.Categories, []string{possession}) || stricter.AcceptsRecoveryCodes || !stricter.Fresh {
		t.Errorf("the stricter of AAL1 without codes and a fresh AAL2 is %+v", stricter)
	}

	keys := aal2().deviceBound().acceptingInstead([]string{"recovery", "totp"}).atLeast(aal2().phishingResistant().acceptingInstead([]string{"recovery"}))
	if !keys.DeviceBound || !slices.Equal(keys.PhishingResistanceExceptions, []string{"recovery"}) {
		t.Errorf("the stricter of two keys is %+v", keys)
	}
	if !aal2().same(aal2()) || aal2().same(aal2().freshlyProved()) {
		t.Error("requirements aren't told apart by what they ask")
	}
}

func TestALapsedLevelTakesTheOnesAboveAlong(t *testing.T) {
	t.Parallel()

	// AAL2 may go unused for less time than AAL3 here, so only taking AAL3
	// along with it lapses AAL3 at once.
	cfg := Config{Sessions: Sessions{Idle: 2 * time.Hour, Absolute: 30 * 24 * time.Hour}}
	cfg.Sessions.Levels.AAL2 = LevelLimits{Idle: 10 * time.Minute}
	cfg.Sessions.Levels.AAL3 = LevelLimits{Idle: time.Hour}
	client := laraveltest.New(t, laravel.Options{Routes: laravel.Routes{
		Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/touch", func(r *web.Request) *web.Response {
				touchAssurance(r, cfg)

				return web.JSON(lapsedLevels(r))
			})
		},
	}})
	client.FreezeSecond()
	b := client.NewBrowser()

	b.GetJSON("/touch").AssertOK().AssertExactJSON(map[string]any{})

	client.Travel(11 * time.Minute)
	now := float64(client.Now().Unix())
	b.GetJSON("/touch").AssertOK().AssertExactJSON(map[string]any{"2": now, "3": now})
}

func TestANewAppAddedWithoutThePasswordIsNotCountedOnForConfirming(t *testing.T) {
	t.Parallel()

	now := time.Now()
	cfg := Config{EstablishedAfter: 7 * 24 * time.Hour}
	password := authenticator{ID: "password", Factor: "password", Name: "Password", virtual: true}
	// An app added a moment ago without the password typed for it isn't
	// counted on yet, so confirming asks only for what the account counts
	// on (the password), and the uncounted app does not satisfy confirmsTakeAway
	// (while confirmsChange also requires showing possession).
	added := now
	meta := `{"added_without_password":true}`
	totp := authenticator{ID: "app", Factor: "totp", CreatedAt: &added, Meta: &meta}

	u := userKeyring{cfg: cfg, now: now, all: []authenticator{password, totp}}
	required := (confirming{u}).requirement(aal2().ifEnrolled(), true, nil)
	if slices.Contains(required.Categories, possession) {
		t.Errorf("for a password and an uncounted app a fresh verification asks %+v, want password alone", required)
	}
	if !(confirming{u}).isMet(required, []verification{password.wouldProve(1)}, confirmsTakeAway) {
		t.Error("the password isn't a fresh verification for take-away when the new app isn't counted")
	}
	if (confirming{u}).isMet(required, []verification{password.wouldProve(1)}, confirmsChange) {
		t.Error("the password alone meets confirmsChange without showing possession")
	}
	if !(confirming{u}).isMet(required, []verification{password.wouldProve(1), totp.wouldProve(1)}, confirmsChange) {
		t.Error("the password plus showing possession doesn't meet confirmsChange")
	}
	if (confirming{u}).isMet(required, []verification{totp.wouldProve(1)}, confirmsChange) {
		t.Error("an uncounted app alone satisfies confirmsChange")
	}
}
