package keyring_test

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	"github.com/keyringphp/keyring/go/keyring"
)

// Risk signals and what's done about them, at sign in and on signed-in
// requests, as the PHP package's RiskEngine, AssessRisk,
// EnsureNotRiskLocked and AuthenticateSession::assessRisk() have them.

var (
	london  = map[string]string{"CF-IPCountry": "GB", "CF-IPCity": "London", "CF-IPLatitude": "51.5072", "CF-IPLongitude": "-0.1276"}
	newYork = map[string]string{"CF-IPCountry": "US", "CF-IPCity": "New York", "CF-IPLatitude": "40.7128", "CF-IPLongitude": "-74.0060"}
)

const (
	safariOnMac      = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"
	firefoxOnWindows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0"
)

// from is the browser sending these headers too.
func from(b *laraveltest.Client, headers map[string]string) *laraveltest.Client {
	for name, value := range headers {
		b = b.WithHeader(name, value)
	}

	return b
}

// asking is the header that makes a found signal with a name of its own
// find something.
const asking = "X-Test-Risk"

// found is a signal of the test's own that finds score. With asked, only
// for a request whose X-Test-Risk header is its signal's name.
type found struct {
	signal string
	score  int
	asked  bool
	at     []keyring.Checkpoint
}

func (f found) Assess(a *keyring.Assessment) (*keyring.Finding, error) {
	if f.asked && a.Request.Header.Get(asking) != f.signal {
		return nil, nil
	}

	return &keyring.Finding{Signal: f.signal, Score: f.score, Reason: f.signal + " found."}, nil
}

func (f found) Checkpoints() []keyring.Checkpoint {
	if f.at == nil {
		return []keyring.Checkpoint{keyring.CheckpointLogin}
	}

	return f.at
}

// locating has Keyring read Cloudflare's location headers.
func locating(cfg *keyring.Config) {
	cfg.Devices.Locator = keyring.CloudflareLocator()
}

// seenRisks keeps each risk Keyring answered, with Keyring's own answer.
type seenRisks struct {
	mu    sync.Mutex
	risks []*keyring.Risk
	at    []keyring.Checkpoint
}

func (s *seenRisks) respond(_ context.Context, risk *keyring.Risk, at keyring.Checkpoint) keyring.Action {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.risks = append(s.risks, risk)
	s.at = append(s.at, at)

	return keyring.DefaultRiskResponse(risk)
}

// last is the findings of the last risk answered, by name.
func (s *seenRisks) last(t testing.TB) []string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.risks) == 0 {
		t.Fatal("no risk was assessed")
	}
	var names []string
	for _, finding := range s.risks[len(s.risks)-1].Findings {
		names = append(names, finding.Signal)
	}

	return names
}

// reasons is the reasons of the last risk answered.
func (s *seenRisks) reasons() []string {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.risks[len(s.risks)-1].Reasons()
}

// riskEntries are the security log's risk_ entries, oldest first.
func riskEntries(t testing.TB, client *laraveltest.Client) []eventRow {
	t.Helper()

	var risky []eventRow
	for _, row := range events(t, client) {
		if strings.HasPrefix(row.Type, "risk_") {
			risky = append(risky, row)
		}
	}

	return risky
}

// lockOut puts a risk lock on the user's account for an hour, as a risk
// answer with LockFor does.
func lockOut(t testing.TB, client *laraveltest.Client, id int64) {
	t.Helper()

	if err := cache.Put(client.Context(), keyring.RiskLockKeyForTest(`App\Models\User`, id), true, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func TestRiskReachesTheLevelItsScoreDoesAndStopsAt100(t *testing.T) {
	levels := keyring.RiskLevels{Medium: 30, High: 60, Critical: 90}
	finding := func(signal string, score int) keyring.Finding {
		return keyring.Finding{Signal: signal, Score: score, Reason: signal + " found"}
	}

	for _, c := range []struct {
		findings []keyring.Finding
		score    int
		level    keyring.RiskLevel
	}{
		{nil, 0, keyring.RiskLow},
		{[]keyring.Finding{finding("a", 29)}, 29, keyring.RiskLow},
		{[]keyring.Finding{finding("a", 15), finding("b", 15)}, 30, keyring.RiskMedium},
		{[]keyring.Finding{finding("a", 60)}, 60, keyring.RiskHigh},
		{[]keyring.Finding{finding("a", 60), finding("b", 60)}, 100, keyring.RiskCritical},
	} {
		risk := keyring.NewRisk(c.findings, levels)
		if risk.Score != c.score || risk.Level != c.level {
			t.Errorf("%v: %d %s, want %d %s", c.findings, risk.Score, risk.Level, c.score, c.level)
		}
	}

	risk := keyring.NewRisk([]keyring.Finding{finding("a", 60), finding("b", 60)}, levels)
	if !risk.Has("b") || risk.Has("c") || !slices.Equal(risk.Reasons(), []string{"a found", "b found"}) || !risk.IsElevated() {
		t.Errorf("%+v", risk)
	}
	var none *keyring.Risk
	if none.Has("a") || none.IsElevated() || len(none.Reasons()) != 0 {
		t.Error("a nil risk has something")
	}
}

func TestKeyringsOwnAnswerGoesByLevelAndSomeFindingsWhateverTheyScored(t *testing.T) {
	levels := keyring.RiskLevels{Medium: 30, High: 60, Critical: 90}
	answer := func(signal string, score int) keyring.Action {
		return keyring.DefaultRiskResponse(keyring.NewRisk([]keyring.Finding{{Signal: signal, Score: score}}, levels))
	}

	for score, want := range map[int]keyring.Action{
		0:  {},
		30: {StepUp: true},
		60: {StepUp: true, Notify: true},
		90: {Deny: true, Reauthenticate: true, RevokeSessions: true, Notify: true},
	} {
		if got := answer("x", score); got != want {
			t.Errorf("%d: %+v, want %+v", score, got, want)
		}
	}
	for _, told := range []string{keyring.FindingSuccessAfterFailures, keyring.FindingInactiveAccount, keyring.FindingCredentialStuffing} {
		if got := answer(told, 1); got != (keyring.Action{Notify: true}) {
			t.Errorf("%s: %+v", told, got)
		}
	}
	if got := answer(keyring.FindingBreachedPassword, 40); got != (keyring.Action{StepUp: true, ChangePassword: true}) {
		t.Errorf("breached: %+v", got)
	}
}

func TestAnActionIsNamedByItsStrongestPart(t *testing.T) {
	for want, action := range map[string]keyring.Action{
		"denied":           {Deny: true, Notify: true},
		"reauthenticate":   {Reauthenticate: true},
		"locked":           {StepUp: true, LockFor: time.Minute, ChangePassword: true},
		"password_change":  {StepUp: true, ChangePassword: true},
		"step_up":          {StepUp: true, Notify: true},
		"revoked_sessions": {RevokeSessions: true},
		"notified":         {Notify: true},
		"allowed":          {},
	} {
		if got := action.Name(); got != want {
			t.Errorf("%+v is %q, want %q", action, got, want)
		}
	}
	if (keyring.Action{}).DoesSomething() || !(keyring.Action{LockFor: time.Second}).DoesSomething() {
		t.Error("DoesSomething")
	}
}

func TestARiskLockIsKeyedAsThePHPPackageKeysIt(t *testing.T) {
	// sha1('App\Models\User|7'), as PHP makes it.
	if got := keyring.RiskLockKeyForTest(`App\Models\User`, 7); got != "keyring:risk-lock:d8fab8715298cd6ae9306d07a6b40a7a1168d077" {
		t.Errorf("%s", got)
	}
}

func TestWithoutSignalsASignInLogsNoRisk(t *testing.T) {
	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	if entries := riskEntries(t, client); len(entries) != 0 {
		t.Errorf("%v", typesOf(entries))
	}
	if got := keyring.From[user](client.Context()).SignalsAt(keyring.CheckpointLogin); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestTheSignalsAtACheckpointAreListedInTheirOrder(t *testing.T) {
	k := quick().RiskSignals(found{signal: "a"}, keyring.SessionFingerprintChanged{}, found{signal: "b", at: []keyring.Checkpoint{keyring.CheckpointLogin, keyring.CheckpointRequest}})
	newApp(t, k)

	if got := k.SignalsAt(keyring.CheckpointLogin); len(got) != 2 || got[0].(found).signal != "a" || got[1].(found).signal != "b" {
		t.Errorf("at sign in: %v", got)
	}
	if got := k.SignalsAt(keyring.CheckpointRequest); len(got) != 2 {
		t.Errorf("on requests: %v", got)
	}
}

func TestAMediumRiskIsLoggedAndAsksForTheSecondFactorATrustedDeviceWouldSkip(t *testing.T) {
	// A policy that asks everyone for the password alone.
	alone := func(context.Context, *user, keyring.Attempt) keyring.Requirement { return keyring.AAL1.Requirement() }
	client := newApp(t, quick(withDevices).Require(alone).RiskSignals(found{signal: "medium", score: 30, asked: true}))
	userWithApp(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	b := browser(client, "Browser 2").WithHeader(asking, "medium")
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	entries := riskEntries(t, client)
	if len(entries) != 1 || entries[0].Type != "risk_step_up" || entries[0].Severity != "notice" ||
		text(entries[0].Meta) != `{"checkpoint":"login","score":30,"reasons":["medium found."]}` {
		t.Fatalf("%+v", entries)
	}
}

func TestAMediumRiskLetsAUserWithOnlyAPasswordIn(t *testing.T) {
	client := newApp(t, quick().RiskSignals(found{signal: "medium", score: 30}))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK().AssertJSONPath("status", "authenticated")
	assertTypes(t, riskEntries(t, client), "risk_step_up")
}

func TestAHighRiskEmailsTheOwnerTheReasons(t *testing.T) {
	client := newApp(t, quick().RiskSignals(found{signal: "high", score: 60}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	mailed := queuedTo(fake, "taylor@example.test")
	if len(mailed) != 1 || mailed[0].Subject != "Unusual activity on your account" ||
		!strings.Contains(mailed[0].Text, "We noticed something unusual and asked for extra verification: high found.") {
		t.Fatalf("%+v", mailed)
	}
}

func TestACriticalRiskRefusesTheSignInAsAWrongPasswordAndSignsNobodyOut(t *testing.T) {
	client := newApp(t, quick().RiskSignals(found{signal: "critical", score: 90, asked: true}))
	createUser(t, client, "taylor@example.test")
	first := browser(client, "Browser 1")
	signIn(first, "taylor@example.test", password).AssertOK()

	second := browser(client, "Browser 2").WithHeader(asking, "critical")
	res := signIn(second, "taylor@example.test", password).AssertStatus(422)
	res.AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	if signedIn(t, second) || !signedIn(t, first) {
		t.Fatal("the critical risk signed the wrong browser in or out")
	}
	logged := typesOf(events(t, client))
	if count(logged, "factor_failed") != 0 || count(logged, "signed_in") != 1 || count(logged, "risk_denied") != 1 {
		t.Errorf("%q", logged)
	}
	entries := riskEntries(t, client)
	if entries[0].Severity != "warning" || text(entries[0].Meta) != `{"checkpoint":"login","score":90,"reasons":["critical found."]}` {
		t.Errorf("%+v", entries[0])
	}
}

func TestARefusedSignInCountsAgainstTheAccount(t *testing.T) {
	client := newApp(t, quick().RiskSignals(found{signal: "critical", score: 90, asked: true}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	refused := browser(client, "Browser 1").WithHeader(asking, "critical")

	for range 5 {
		signIn(refused, "taylor@example.test", password).AssertStatus(422)
	}

	// The account's five a minute are used up, the risk refusals among
	// them.
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertStatus(429)
}

func TestASignInNeverSignsAnyoneOutWhateverTheAnswer(t *testing.T) {
	everywhere := func(context.Context, *keyring.Risk, keyring.Checkpoint) keyring.Action {
		return keyring.Action{StepUp: true, RevokeSessions: true}
	}
	client := newApp(t, quick().RiskSignals(found{signal: "any", score: 1}).RespondToRisk(everywhere))
	createUser(t, client, "taylor@example.test")
	first := browser(client, "Browser 1")
	signIn(first, "taylor@example.test", password).AssertOK()

	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()

	if !signedIn(t, first) {
		t.Error("a sign in signed the other browser out")
	}
	assertTypes(t, riskEntries(t, client), "risk_step_up", "risk_step_up")
}

func TestALockRefusesEverySignInUntilItRunsOutOrIsLifted(t *testing.T) {
	client := newApp(t, passwords(passwordAction{}))
	id := createUser(t, client, "taylor@example.test")
	lockOut(t, client, id)
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertStatus(422).AssertJSONPath("errors.email.0", "These credentials do not match our records.")
	if count(loggedTypes(t, client), "factor_failed") != 0 {
		t.Error("a locked account's right password was logged as a wrong one")
	}

	// Keyring.Unlock lifts it.
	if err := keyring.From[user](client.Context()).Unlock(client.Context(), &user{ID: id}); err != nil {
		t.Fatal(err)
	}
	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()

	// It runs out.
	lockOut(t, client, id)
	signIn(b, "taylor@example.test", password).AssertStatus(422)
	client.Travel(time.Hour + time.Second)
	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()

	// A reset lifts it.
	lockOut(t, client, id)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	b.PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "a brand new passphrase of mine")).AssertOK()
	signIn(b, "taylor@example.test", "a brand new passphrase of mine").AssertOK()
}

func TestALockPlacedDuringASignInRefusesItsSecondFactor(t *testing.T) {
	client := newApp(t, quick())
	id, _ := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	lockOut(t, client, id)

	answer(b, "totp", code(client, 0)).AssertStatus(422)
	if signedIn(t, b) {
		t.Error("the right code signed a locked account in")
	}
}

func TestALockDoesntStopAConfirm(t *testing.T) {
	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()
	client.Travel(16 * time.Minute)

	lockOut(t, client, id)

	b.GetJSON("/confirm").AssertOK()
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
}

func TestALockSignsOutABrowserRememberMeWouldBringBack(t *testing.T) {
	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	held := heldAfter(rememberMe(t, browser(client, "Browser 1")))
	lockOut(t, client, id)

	back := lostSession(t, client, held, "Browser 1")
	back.GetJSON("/user/sessions").AssertStatus(401)

	// The record "remember me" would carry on ends too.
	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].RevokedAt == nil || text(rows[0].EndReason) != "risk" {
		t.Fatalf("%+v", rows)
	}
	logged := events(t, client)
	last := logged[len(logged)-1]
	if last.Type != "session_ended" || text(last.Meta) != `{"reason":"risk"}` {
		t.Errorf("%+v", last)
	}
}

func TestALockPlacedAtSignInKeepsTrustedDevicesAndOneOnARequestDoesnt(t *testing.T) {
	lock := func(_ context.Context, risk *keyring.Risk, _ keyring.Checkpoint) keyring.Action {
		return keyring.Action{LockFor: time.Hour * time.Duration(len(risk.Findings))}
	}
	client := newApp(t, quick(withDevices).RespondToRisk(lock).RiskSignals(
		found{signal: "login", score: 1, asked: true},
		found{signal: "request", score: 1, asked: true, at: []keyring.Checkpoint{keyring.CheckpointRequest}},
	))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answerTrusting(b, "totp", code(client, 0)).GetJSON("/user/sessions").AssertOK()

	// Locked as it goes on to its second factor, which the lock then
	// refuses.
	other := browser(client, "Browser 2").WithHeader(asking, "login")
	passwordStep(t, other, "taylor@example.test")
	answer(other, "totp", code(client, 0)).AssertStatus(422)
	if got := trustedDevices(t, client); len(got) != 1 {
		t.Fatalf("after a lock at sign in: %v", got)
	}

	b.WithHeader(asking, "request").GetJSON("/user/sessions").AssertOK()
	if got := trustedDevices(t, client); len(got) != 0 {
		t.Errorf("after a lock on a request: %v", got)
	}
	assertTypes(t, riskEntries(t, client), "risk_locked", "risk_locked")
}

func TestNewDeviceFindsABrowserTheAccountHasntUsed(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick(withDevices).RiskSignals(keyring.NewDevice{}).RespondToRisk(seen.respond))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	if got := seen.last(t); !slices.Equal(got, []string{"new_device"}) {
		t.Errorf("first: %v", got)
	}

	b.PostJSON("/logout", nil).AssertNoContent()
	signIn(b, "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Errorf("again: %v", got)
	}
}

func TestNewDeviceSaysNothingWithoutDevices(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick().RiskSignals(keyring.NewDevice{}).RespondToRisk(seen.respond))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestNewCountryAndImpossibleTravelFindASignInAnOceanAway(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick(withDevices, locating).RiskSignals(keyring.NewCountry{}, keyring.ImpossibleTravel{}).RespondToRisk(seen.respond))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	signIn(from(browser(client, "Browser 1"), london), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Fatalf("first: %v", got)
	}

	client.Travel(10 * time.Minute)
	signIn(from(browser(client, "Browser 2"), newYork), "taylor@example.test", password).AssertStatus(422)
	if got := seen.reasons(); !slices.Equal(got, []string{"Signing in from a new country (US).", "5570 km from the last sign in, 10 minutes later."}) {
		t.Errorf("%q", got)
	}
	// 90: refused, as a sign in, so signing nobody out.
	assertTypes(t, riskEntries(t, client), "risk_denied")
}

func TestTravelThatCouldBeMadeInTimeIsNothing(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick(withDevices, locating).RiskSignals(keyring.ImpossibleTravel{}).RespondToRisk(seen.respond))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	signIn(from(browser(client, "Browser 1"), london), "taylor@example.test", password).AssertOK()
	// 5570 km in 7 hours is under 900 km an hour.
	client.Travel(7 * time.Hour)
	signIn(from(browser(client, "Browser 2"), newYork), "taylor@example.test", password).AssertOK()

	if got := seen.last(t); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestNewCountryLeavesOutDevicesSignedOutAndPlacesNobodyFirst(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick(withDevices, locating).RiskSignals(keyring.NewCountry{}).RespondToRisk(seen.respond))
	createUser(t, client, "taylor@example.test")

	// No device seen anywhere yet: nothing to call new.
	signIn(from(browser(client, "Browser 1"), newYork), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Fatalf("%v", got)
	}

	if _, err := db.Exec(client.Context(), "update keyring_devices set revoked_at = ?", date.Now(client.Context()).UTC().Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	signIn(from(browser(client, "Browser 2"), london), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Errorf("a signed-out device's country counted: %v", got)
	}
}

// logFor writes entries of a type about the user to the security log.
func logFor(t testing.TB, client *laraveltest.Client, id int64, entryType string, times int) {
	t.Helper()

	k := keyring.From[user](client.Context())
	for range times {
		if _, err := k.RecordOrFail(client.Context(), keyring.Entry[user]{Type: entryType, User: &user{ID: id}}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRepeatedFactorFailuresCountFailedSecondFactors(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick().RiskSignals(keyring.RepeatedFactorFailures{}).RespondToRisk(seen.respond))
	id := createUser(t, client, "taylor@example.test")

	logFor(t, client, id, "second_factor_failed", 4)
	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Fatalf("four: %v", got)
	}

	logFor(t, client, id, "second_factor_failed", 1)
	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	if got := seen.reasons(); !slices.Equal(got, []string{"5 failed second factors in the last 15m."}) || seen.risks[len(seen.risks)-1].Score != 25 {
		t.Fatalf("five: %q", got)
	}

	logFor(t, client, id, "second_factor_failed", 5)
	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	if score := seen.risks[len(seen.risks)-1].Score; score != 50 {
		t.Errorf("ten score %d", score)
	}

	// Only the last 15 minutes.
	client.Travel(16 * time.Minute)
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Errorf("later: %v", got)
	}
}

func TestSuccessAfterFailuresCountsSinceTheLastSignIn(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick().RiskSignals(keyring.SuccessAfterFailures{}).RespondToRisk(seen.respond))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 5 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}
	client.Travel(61 * time.Second)
	signIn(b, "taylor@example.test", password).AssertOK()
	if got := seen.reasons(); !slices.Equal(got, []string{"Signed in after 5 failed attempts in the last 1h."}) {
		t.Fatalf("%q", got)
	}
	// 30 asks for more, and it's told whatever it scored.
	assertTypes(t, riskEntries(t, client), "risk_step_up")
	if len(queuedTo(fake, "taylor@example.test")) != 1 {
		t.Error("the owner wasn't told")
	}

	b.PostJSON("/logout", nil).AssertNoContent()
	signIn(b, "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Errorf("after signing in: %v", got)
	}
}

func TestCredentialStuffingCountsOtherAccountsThatFailedFromTheAddress(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick().RiskSignals(keyring.CredentialStuffing{}).RespondToRisk(seen.respond))
	createUser(t, client, "taylor@example.test")
	list := browser(client, "Stuffer").WithIP("203.0.113.7")

	// The user's own failures don't count, and names nobody has count as
	// one account together.
	for range 3 {
		signIn(list, "taylor@example.test", wrong).AssertStatus(422)
	}
	for _, email := range []string{"nobody@example.test", "nobody-else@example.test"} {
		signIn(list, email, wrong).AssertStatus(422)
	}
	for _, email := range []string{"a@example.test", "b@example.test", "c@example.test"} {
		createUser(t, client, email)
		signIn(list, email, wrong).AssertStatus(422)
	}
	signIn(list, "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Fatalf("four: %v", got)
	}
	list.PostJSON("/logout", nil).AssertNoContent()

	createUser(t, client, "d@example.test")
	signIn(list, "d@example.test", wrong).AssertStatus(422)
	signIn(list, "taylor@example.test", password).AssertOK()
	if got := seen.reasons(); !slices.Equal(got, []string{"Failed attempts on 5 other accounts from this IP address in the last 1h."}) {
		t.Fatalf("%q", got)
	}

	// Only from that address.
	signIn(browser(client, "Elsewhere").WithIP("198.51.100.1"), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Errorf("elsewhere: %v", got)
	}
}

func TestInactiveAccountFindsTheFirstSignInForALongWhile(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick(withDevices).RiskSignals(keyring.InactiveAccount{}).RespondToRisk(seen.respond))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", nil).AssertNoContent()

	client.Travel(89 * 24 * time.Hour)
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()
	if got := seen.last(t); len(got) != 0 {
		t.Fatalf("89 days: %v", got)
	}
	browser(client, "Browser 2").PostJSON("/logout", nil)

	client.Travel(91 * 24 * time.Hour)
	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertOK()
	if got := seen.reasons(); !slices.Equal(got, []string{"The first sign in for 91 days."}) {
		t.Errorf("%q", got)
	}
}

// openSession writes a session record for the user, last used at the
// given time and open for an hour after now, impersonated by someone else
// or not.
func openSession(t testing.TB, client *laraveltest.Client, id int64, lastActivity int64, impersonated bool) {
	t.Helper()

	kind := keyring.From[user](client.Context()).Config().SessionUserType
	values := db.Values{
		"id": strings.Repeat("s", 40), "user_id": strconv.FormatInt(id, 10), "user_type": kind, "guard": "web",
		"assurance": 1, "authenticated_at": lastActivity, "last_activity_at": lastActivity,
		"expires_at": client.Now().Unix() + 3600, "remembered": false,
	}
	if impersonated {
		values["impersonator_id"] = strconv.FormatInt(id+1, 10)
		values["impersonator_type"] = kind
		values["impersonator_session"] = strings.Repeat("i", 40)
	}
	if err := db.Table("keyring_sessions").Insert(client.Context(), values); err != nil {
		t.Fatal(err)
	}
}

func TestInactiveAccountSaysNothingWhileOneOfTheUsersOwnSessionsIsInUse(t *testing.T) {
	for _, impersonated := range []bool{false, true} {
		t.Run(fmt.Sprint("impersonated ", impersonated), func(t *testing.T) {
			seen := &seenRisks{}
			client := newApp(t, quick(withDevices).RiskSignals(keyring.InactiveAccount{}).RespondToRisk(seen.respond))
			id := createUser(t, client, "taylor@example.test")
			b := browser(client, "Browser 1")
			signIn(b, "taylor@example.test", password).AssertOK()
			b.PostJSON("/logout", nil).AssertNoContent()

			client.Travel(91 * 24 * time.Hour)
			openSession(t, client, id, client.Now().Unix()-60, impersonated)
			signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()

			if got := seen.last(t); (len(got) != 0) != impersonated {
				t.Errorf("impersonated %v: %v", impersonated, got)
			}
		})
	}
}

// changedAddress writes an email change applied that long ago.
func changedAddress(t testing.TB, client *laraveltest.Client, id int64, ago time.Duration) {
	t.Helper()

	now := date.Now(client.Context()).UTC().Truncate(time.Second)
	if err := db.Table("keyring_pending_changes").Insert(client.Context(), db.Values{
		"id": strings.ToLower(strings.Repeat("0", 26)), "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"attribute": "email", "value": "encrypted", "confirm_token": strings.Repeat("c", 64), "revert_token": strings.Repeat("r", 64),
		"applied_at": now.Add(-ago), "expires_at": now, "created_at": now.Add(-ago), "updated_at": now.Add(-ago),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestRecentlyChangedRecoveryFindsAnAddressChangedThisWeek(t *testing.T) {
	for ago, finds := range map[time.Duration]bool{2 * 24 * time.Hour: true, 8 * 24 * time.Hour: false} {
		t.Run(ago.String(), func(t *testing.T) {
			seen := &seenRisks{}
			client := newApp(t, quick().RiskSignals(keyring.RecentlyChangedRecovery{}).RespondToRisk(seen.respond))
			id := createUser(t, client, "taylor@example.test")
			changedAddress(t, client, id, ago)

			signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

			if got := seen.last(t); (len(got) == 1 && got[0] == "recent_recovery_change") != finds {
				t.Errorf("%s ago: %v", ago, got)
			}
		})
	}
}

func TestBreachedPasswordHoldsAUserWhosePasswordIsInABreach(t *testing.T) {
	client := newApp(t, quick().RiskSignals(keyring.BreachedPassword{}))
	fake := httpclienttest.New(client).PreventStrayRequests()
	_, suffix := rangeOf(password)
	fake.Respond("api.pwnedpasswords.com/range/*", httpclienttest.Text(padded(suffix+":3")))
	id := createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	reasons, err := db.Table("keyring_password_holds").Where("authenticatable_id", "=", id).WhereNull("lifted_at").Pluck[*string](client.Context(), "reason")
	if err != nil || len(reasons) != 1 || text(reasons[0]) != "breached_password" {
		t.Fatalf("holds %v, %v", reasons, err)
	}
	entries := riskEntries(t, client)
	if len(entries) != 1 || entries[0].Type != "risk_password_change" {
		t.Errorf("%v", typesOf(entries))
	}
}

func TestBreachedPasswordTakesPaddingAndNoAnswerAsNotBreached(t *testing.T) {
	for name, answer := range map[string]httpclienttest.Answer{
		"padding":  httpclienttest.Text(padded()),
		"an error": httpclienttest.Status(500),
	} {
		t.Run(name, func(t *testing.T) {
			seen := &seenRisks{}
			client := newApp(t, quick().RiskSignals(keyring.BreachedPassword{}).RespondToRisk(seen.respond))
			httpclienttest.New(client).PreventStrayRequests().Respond("api.pwnedpasswords.com/*", answer)
			createUser(t, client, "taylor@example.test")

			signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
			if got := seen.last(t); len(got) != 0 {
				t.Errorf("%v", got)
			}
		})
	}
}

// fingerprinted is an application running SessionFingerprintChanged on
// signed-in requests, and the user signed in from Safari on a Mac.
func fingerprinted(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *laraveltest.Client, *webtest.Response) {
	t.Helper()

	client := newApp(t, quick(configure...).RiskSignals(keyring.SessionFingerprintChanged{}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, safariOnMac)
	res := signIn(b, "taylor@example.test", password).AssertOK()

	return client, b, res
}

func TestASessionInAnotherBrowserForgetsWhatItProvedOnANewRecord(t *testing.T) {
	client, _, res := fingerprinted(t)
	fake := mailtest.New(client)
	stolen := copyOf(t, client, res.Cookie(sessionCookie(client)), firefoxOnWindows)

	stolen.GetJSON("/user/sessions").AssertOK()
	// Signing out the others wants a verification from the last 15
	// minutes, which the sign in a moment ago was, until the session
	// forgot it.
	stolen.DeleteJSON("/user/sessions", nil).AssertStatus(423)

	// Once: the record now has the browser it moved to.
	entries := riskEntries(t, client)
	if len(entries) != 1 || entries[0].Type != "risk_step_up" ||
		text(entries[0].Meta) != `{"checkpoint":"request","score":60,"reasons":["The session moved from Safari on macOS to Firefox on Windows."]}` {
		t.Fatalf("%+v", entries)
	}
	rows := sessionRows(t, client)
	if len(rows) == 2 && rows[0].RevokedAt == nil {
		rows[0], rows[1] = rows[1], rows[0]
	}
	if len(rows) != 2 || rows[0].RevokedAt == nil || rows[1].RevokedAt != nil || text(rows[1].UserAgent) != firefoxOnWindows || text(rows[1].Origin) != rows[0].ID {
		t.Errorf("%+v", rows)
	}
	if mailed := queuedTo(fake, "taylor@example.test"); len(mailed) != 1 || mailed[0].Subject != "Unusual activity on your account" {
		t.Errorf("%+v", mailed)
	}
}

func TestASessionThatKeepsItsBrowserCarriesOn(t *testing.T) {
	client, b, _ := fingerprinted(t)

	b.DeleteJSON("/user/sessions", nil).AssertOK()

	if entries := riskEntries(t, client); len(entries) != 0 {
		t.Errorf("%v", typesOf(entries))
	}
}

func TestARequestStepUpSignsOutWhereASessionEndsWithItsLevel(t *testing.T) {
	client, _, res := fingerprinted(t, func(cfg *keyring.Config) { cfg.Sessions.EndOnLapse = true })
	stolen := copyOf(t, client, res.Cookie(sessionCookie(client)), firefoxOnWindows)

	stolen.GetJSON("/user/sessions").AssertStatus(401)

	rows := sessionRows(t, client)
	if len(rows) != 1 || text(rows[0].EndReason) != "risk" {
		t.Errorf("%+v", rows)
	}
}

func TestARequestStepUpKeepsASessionSignedInAtNoLevel(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Sessions.EndOnLapse = true }).
		RiskSignals(found{signal: "request", score: 30, at: []keyring.Checkpoint{keyring.CheckpointRequest}, asked: true}),
		webRoutes(ownRememberedSignIn))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	// The application's own sign in, which proved nothing Keyring saw.
	b.PostJSON("/own-remembered-sign-in", map[string]any{}).AssertNoContent()

	b.WithHeader(asking, "request").GetJSON("/user/sessions").AssertOK()

	assertTypes(t, riskEntries(t, client), "risk_step_up")
}

func TestACriticalRiskOnARequestSignsOutEverySession(t *testing.T) {
	client := newApp(t, quick().RiskSignals(found{signal: "request", score: 90, asked: true, at: []keyring.Checkpoint{keyring.CheckpointRequest}}))
	createUser(t, client, "taylor@example.test")
	other := browser(client, "Browser 1")
	signIn(other, "taylor@example.test", password).AssertOK()
	b := browser(client, "Browser 2")
	signIn(b, "taylor@example.test", password).AssertOK()

	b.WithHeader(asking, "request").GetJSON("/user/sessions").AssertStatus(401)

	if signedIn(t, other) {
		t.Error("the other browser is still signed in")
	}
	for _, row := range sessionRows(t, client) {
		if text(row.EndReason) != "risk" {
			t.Errorf("%+v", row)
		}
	}
	logged := loggedTypes(t, client)
	if count(logged, "risk_denied") != 1 || count(logged, "session_ended") < 1 {
		t.Errorf("%q", logged)
	}
}

func TestAnApplicationCanSignOutJustTheSessionThatMoved(t *testing.T) {
	reauthenticate := func(_ context.Context, risk *keyring.Risk, _ keyring.Checkpoint) keyring.Action {
		return keyring.Action{Reauthenticate: risk.IsElevated()}
	}
	client := newApp(t, quick().RespondToRisk(reauthenticate).RiskSignals(keyring.SessionFingerprintChanged{Score: 30}))
	createUser(t, client, "taylor@example.test")
	other := browser(client, "Browser 1")
	signIn(other, "taylor@example.test", password).AssertOK()
	b := browser(client, safariOnMac)
	res := signIn(b, "taylor@example.test", password).AssertOK()

	copyOf(t, client, res.Cookie(sessionCookie(client)), firefoxOnWindows).GetJSON("/user/sessions").AssertStatus(401)

	if !signedIn(t, other) {
		t.Error("the other browser was signed out")
	}
	assertTypes(t, riskEntries(t, client), "risk_reauthenticate")
}

func TestRequestsSteppingUpTogetherJoinTheRecordTheFirstMovedTo(t *testing.T) {
	client, _, _ := fingerprinted(t)
	row := sessionRows(t, client)[0]
	record := row.ID
	taylor := &user{ID: must(strconv.ParseInt(row.UserID, 10, 64))}

	first, err := keyring.MoveRecordQuietlyForTest(client.Context(), taylor, record, "127.0.0.1", firefoxOnWindows)
	if err != nil || first == "" {
		t.Fatalf("%q, %v", first, err)
	}
	joined, err := keyring.MoveRecordQuietlyForTest(client.Context(), taylor, record, "127.0.0.1", firefoxOnWindows)
	if err != nil || joined != first {
		t.Errorf("alongside: %q, %v; want %q", joined, err, first)
	}
	// Another browser's request isn't one of those.
	stays, err := keyring.MoveRecordQuietlyForTest(client.Context(), taylor, record, "127.0.0.1", "Something Else")
	if err != nil || stays != "" {
		t.Errorf("another browser: %q, %v", stays, err)
	}
	if rows := sessionRows(t, client); len(rows) != 2 {
		t.Errorf("%d records", len(rows))
	}
}

func TestARecordARotationMovedToIsntJoined(t *testing.T) {
	client, _, _ := fingerprinted(t)
	row := sessionRows(t, client)[0]
	record := row.ID
	taylor := &user{ID: must(strconv.ParseInt(row.UserID, 10, 64))}
	if _, err := keyring.MoveRecordForTest(client.Context(), taylor, record); err != nil {
		t.Fatal(err)
	}

	stays, err := keyring.MoveRecordQuietlyForTest(client.Context(), taylor, record, "127.0.0.1", safariOnMac)
	if err != nil || stays != "" {
		t.Errorf("%q, %v", stays, err)
	}
}

// inspector is a signal of the application's own that notes what it's
// shown.
type inspector struct {
	mu    *sync.Mutex
	shown *[]string
}

func (i inspector) Assess(a *keyring.Assessment) (*keyring.Finding, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	u := a.User.(*user)
	country, _ := a.Location().Get("country")
	var factors []string
	for _, v := range a.Attempt.Verifications {
		factors = append(factors, v.Factor)
	}
	*i.shown = append(*i.shown, u.Email, string(a.Checkpoint), strings.Join(factors, ","), country.(string))
	if a.IsNewDevice() {
		*i.shown = append(*i.shown, "new")
	}

	return nil, nil
}

func TestASignalOfTheApplicationsOwnSeesTheUserTheAttemptAndTheLocation(t *testing.T) {
	var mu sync.Mutex
	var shown []string
	client := newApp(t, quick(withDevices, locating).RiskSignals(inspector{&mu, &shown}))
	createUser(t, client, "taylor@example.test")

	signIn(from(browser(client, "Browser 1"), london), "taylor@example.test", password).AssertOK()

	if want := []string{"taylor@example.test", "login", "password", "GB", "new"}; !slices.Equal(shown, want) {
		t.Errorf("%q, want %q", shown, want)
	}
}

// riskOnce is a step in place of StepAssessRisk that finds something on
// the first factor only.
type riskOnce struct{}

func (riskOnce) Handle(_ *web.Request, c *keyring.StepContext[user]) error {
	if c.Attempt.Risk == nil {
		c.Attempt.Risk = keyring.NewRisk([]keyring.Finding{{Signal: "mine", Score: 10, Reason: "Mine."}}, keyring.RiskLevels{Medium: 30, High: 60, Critical: 90})
	}

	return nil
}

func TestWhatAStepFoundIsStillThereForThePolicyAtTheNextAnswer(t *testing.T) {
	var mu sync.Mutex
	var risky []bool
	policy := func(_ context.Context, _ *user, attempt keyring.Attempt) keyring.Requirement {
		mu.Lock()
		defer mu.Unlock()
		risky = append(risky, attempt.Risk.Has("mine"))

		return keyring.AAL2.Requirement().IfEnrolled()
	}
	client := newApp(t, quick().Require(policy).Pipeline(func(steps keyring.Steps[user]) keyring.Steps[user] {
		return steps.Replace(keyring.StepAssessRisk, riskOnce{})
	}))
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	if !slices.Equal(risky, []bool{true, true}) {
		t.Errorf("the policy saw the risk %v", risky)
	}
}

func TestWhatTheSignalsFoundIsAssessedOncePerSignIn(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick().RiskSignals(found{signal: "once", score: 1}).RespondToRisk(seen.respond))
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", "000000").AssertStatus(422)
	answer(b, "totp", code(client, 0)).AssertOK()

	if len(seen.risks) != 1 {
		t.Errorf("assessed %d times", len(seen.risks))
	}
}

func TestALockAndACriticalRiskRefuseAPasskeySignIn(t *testing.T) {
	for _, locked := range []bool{true, false} {
		t.Run(fmt.Sprint("locked ", locked), func(t *testing.T) {
			k := quick()
			if !locked {
				k = k.RiskSignals(found{signal: "critical", score: 90})
			}
			client := newApp(t, k)
			id := createUser(t, client, "taylor@example.test")
			p := newPasskey(t)
			p.add(t, client, id, nil)
			if locked {
				lockOut(t, client, id)
			}
			b := browser(client, "Browser 1")

			refusedPasskey(t, signInWithPasskey(b, p.assert(t, loginOptions(t, b))))

			if signedIn(t, b) {
				t.Error("the passkey signed in")
			}
			if count(loggedTypes(t, client), "factor_failed") != 0 {
				t.Error("a right passkey was logged as a wrong one")
			}
		})
	}
}

func TestASessionSteppedUpNearItsIdleLimitCarriesOnFromTheStepUp(t *testing.T) {
	client, _, res := fingerprinted(t, func(cfg *keyring.Config) { cfg.Sessions.Idle = 10 * time.Minute })
	client.FreezeSecond()
	stolen := copyOf(t, client, res.Cookie(sessionCookie(client)), firefoxOnWindows)

	client.Travel(9 * time.Minute)
	stolen.GetJSON("/user/sessions").AssertOK()
	assertTypes(t, riskEntries(t, client), "risk_step_up")

	// The step-up was a use of the session, on the record it moved to.
	client.Travel(2 * time.Minute)
	stolen.GetJSON("/user/sessions").AssertOK()
}

func TestTravelToAPointWhoseDistanceIsntANumberIsNothing(t *testing.T) {
	seen := &seenRisks{}
	client := newApp(t, quick(withDevices, locating).RiskSignals(keyring.ImpossibleTravel{}).RespondToRisk(seen.respond))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	// Antipodes a rounding error apart, whose haversine is NaN.
	here := map[string]string{"CF-IPCountry": "NE", "CF-IPLatitude": "10", "CF-IPLongitude": "0"}
	there := map[string]string{"CF-IPCountry": "KI", "CF-IPLatitude": "-10", "CF-IPLongitude": "180"}

	signIn(from(browser(client, "Browser 1"), here), "taylor@example.test", password).AssertOK()
	client.Travel(10 * time.Minute)
	signIn(from(browser(client, "Browser 2"), there), "taylor@example.test", password).AssertOK()

	if got := seen.last(t); len(got) != 0 {
		t.Errorf("%v: %q", got, seen.reasons())
	}
}

func TestAddingSignalsOrAnAnswerAfterRegisterPanics(t *testing.T) {
	for name, change := range map[string]func(k *keyring.Keyring[user]){
		"signals": func(k *keyring.Keyring[user]) { k.RiskSignals(keyring.NewDevice{}) },
		"answer":  func(k *keyring.Keyring[user]) { k.RespondToRisk((&seenRisks{}).respond) },
	} {
		t.Run(name, func(t *testing.T) {
			k := quick()
			newApp(t, k)

			defer func() {
				if recover() == nil {
					t.Error("a change after Register was taken")
				}
			}()
			change(k)
		})
	}
}

func TestEnforcingNoRiskTakesItAsNothingFound(t *testing.T) {
	var seen []*keyring.Risk
	client := newApp(t, quick().RespondToRisk(func(_ context.Context, risk *keyring.Risk, _ keyring.Checkpoint) keyring.Action {
		seen = append(seen, risk)

		return keyring.Action{ChangePassword: true}
	}))
	createUser(t, client, "taylor@example.test")

	action, err := keyring.From[user](client.Context()).Enforce(client.Context(), taylor(t, client), nil, keyring.CheckpointRequest)
	if err != nil || !action.ChangePassword {
		t.Fatalf("%+v, %v", action, err)
	}
	if len(seen) != 1 || seen[0] == nil || len(seen[0].Findings) != 0 || seen[0].Score != 0 {
		t.Errorf("the answer saw %+v", seen)
	}
	if count, _ := db.Table("keyring_password_holds").Count(client.Context()); count != 1 {
		t.Errorf("%d holds", count)
	}
	assertTypes(t, riskEntries(t, client), "risk_password_change")
}
