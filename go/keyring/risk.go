package keyring

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// Risk signals, as the PHP package's Keyring\Risk: things that make a sign
// in or a session look suspicious, such as a new device, a new country, or
// a session cookie turning up in another browser. Each signal that finds
// something adds a score, the scores add up to at most 100, and the total
// reaches a [RiskLevel] (Risk.Levels). Keyring answers each level, or the
// application does ([Keyring.RespondToRisk]).
//
// An application picks its signals with [Keyring.RiskSignals], which
// starts with none, as the PHP package's RiskEngine does until
// Keyring::risk()->signals():
//
//	keyring.New[models.User]().RiskSignals(
//		keyring.SessionFingerprintChanged{},
//		keyring.RepeatedFactorFailures{},
//		keyring.SuccessAfterFailures{},
//		keyring.NewDevice{},
//		keyring.InactiveAccount{},
//	)
//
// They run at sign in once the first factor is right (StepAssessRisk, once
// per sign in), and those that say so ([Signal]) on every signed-in
// request, in AuthenticateSession. Keyring's own answer, until the
// application gives one:
//
//   - medium (30 or more) asks for another factor at sign in, when the
//     user has one, and for a fresh verification before anything
//     sensitive on a signed-in request;
//   - high (60 or more) does that and emails the owner;
//   - critical (90 or more) refuses the sign in, as a wrong password is
//     refused, or signs every session of the account out, and emails the
//     owner.
//
// A sign in after several failures, after a long quiet spell or from an
// address where other accounts failed is told to the owner whatever it
// scored (OWASP ASVS 5.0.0, 6.3.5), and a password found in a breach is
// held until the user chooses another (NIST SP 800-63B-4, Sec. 3.1.1.2).
// A sign in never signs anyone out: it hasn't proved who's behind it.

// Checkpoint is where risk is assessed, as the PHP package's Checkpoint.
type Checkpoint string

const (
	// CheckpointLogin is a sign in, once its first factor is right: every
	// signal that lists it can run.
	CheckpointLogin Checkpoint = "login"
	// CheckpointRequest is every signed-in request: only cheap signals.
	CheckpointRequest Checkpoint = "request"
)

// RiskLevel is how much the findings add up to, as the PHP package's
// Level, by the scores in [Risk.Levels].
type RiskLevel int

const (
	RiskLow RiskLevel = iota
	RiskMedium
	RiskHigh
	RiskCritical
)

// String is the level's name, as the PHP package's Level cases name it.
func (l RiskLevel) String() string {
	switch l {
	case RiskMedium:
		return "medium"
	case RiskHigh:
		return "high"
	case RiskCritical:
		return "critical"
	}

	return "low"
}

// Of is the level a score reaches, as the PHP package's Level::forScore().
func (levels RiskLevels) Of(score int) RiskLevel {
	switch {
	case score >= levels.Critical:
		return RiskCritical
	case score >= levels.High:
		return RiskHigh
	case score >= levels.Medium:
		return RiskMedium
	}

	return RiskLow
}

// Finding is what one signal noticed, and how much it matters (0 to 100),
// as the PHP package's Finding. Signal is what [Risk.Has] looks for, and
// Reason goes in the suspicious_activity email and the security log.
type Finding struct {
	// Signal is the finding's name, such as new_device.
	Signal string `json:"signal"`
	Score  int    `json:"score"`
	Reason string `json:"reason"`
}

// Risk is what the signals found in one assessment, as the PHP package's
// Risk: Score is their scores added up, to at most 100, and Level the
// level that reaches. Make one with [NewRisk].
type Risk struct {
	Findings []Finding
	Score    int
	Level    RiskLevel
}

// NewRisk is the risk of these findings at these levels, as the PHP
// package's new Risk($findings).
func NewRisk(findings []Finding, levels RiskLevels) *Risk {
	if findings == nil {
		findings = []Finding{}
	}
	score := 0
	for _, finding := range findings {
		score += finding.Score
	}
	score = min(score, 100)

	return &Risk{Findings: findings, Score: score, Level: levels.Of(score)}
}

// Has reports whether the signal found something, by its finding's name.
// A nil Risk has nothing.
func (risk *Risk) Has(signal string) bool {
	return risk != nil && slices.ContainsFunc(risk.Findings, func(f Finding) bool { return f.Signal == signal })
}

// Reasons are each finding's reason, in order.
func (risk *Risk) Reasons() []string {
	reasons := []string{}
	if risk == nil {
		return reasons
	}
	for _, finding := range risk.Findings {
		reasons = append(reasons, finding.Reason)
	}

	return reasons
}

// IsElevated reports whether it's above [RiskLow].
func (risk *Risk) IsElevated() bool {
	return risk != nil && risk.Level != RiskLow
}

// Action is what to do about a risk, as the PHP package's Action: the
// zero Action allows it, and each field adds to what's done.
//
//	keyring.Action{StepUp: true, Notify: true}
//	keyring.Action{Deny: true, RevokeSessions: true, LockFor: time.Hour, Notify: true}
//	keyring.Action{StepUp: true, ChangePassword: true}
type Action struct {
	// StepUp asks for another factor at sign in, when the user has one,
	// and on a signed-in request for a fresh verification before anything
	// sensitive: the session forgets what it proved.
	StepUp bool
	// Reauthenticate signs a signed-in session out, so the user signs in
	// again.
	Reauthenticate bool
	// Deny refuses the sign in, with the same answer as a wrong password,
	// or signs a signed-in session out.
	Deny bool
	// RevokeSessions signs every session of the account out, with its
	// "remember me" cookies and trusted devices. Never at sign in: someone
	// with only the password could sign the owner out as often as they
	// liked.
	RevokeSessions bool
	// LockFor refuses every sign in to the account for this long, as a
	// wrong password is refused, and on a signed-in request stops trusting
	// its devices. A password reset lifts it, so it can't keep the owner
	// out for good. Zero locks nothing.
	LockFor time.Duration
	// Notify emails the owner (suspicious_activity), with the reasons.
	Notify bool
	// ChangePassword holds the user until they choose a new password
	// ([Keyring.RequirePasswordChange]), for a signal that says theirs is
	// known to someone else, like [BreachedPassword]. They can still sign
	// in.
	ChangePassword bool
}

// DoesSomething reports whether the action does anything at all.
func (a Action) DoesSomething() bool {
	return a.StepUp || a.Reauthenticate || a.Deny || a.RevokeSessions || a.LockFor > 0 || a.Notify || a.ChangePassword
}

// Name is a short name for logs, the strongest part of the action, as the
// PHP package's Action::name(): the security log writes risk_ and it.
func (a Action) Name() string {
	switch {
	case a.Deny:
		return "denied"
	case a.Reauthenticate:
		return "reauthenticate"
	case a.LockFor > 0:
		return "locked"
	case a.ChangePassword:
		return "password_change"
	case a.StepUp:
		return "step_up"
	case a.RevokeSessions:
		return "revoked_sessions"
	case a.Notify:
		return "notified"
	}

	return "allowed"
}

// Signal is one thing that might make a sign in or a session suspicious,
// as the PHP package's Signal: small and focused, its findings adding up
// to a level. Assess returns what it found, or nil when nothing's wrong;
// an error fails the sign in, or the request, with it. It runs at sign in,
// unless it has a Checkpoints() []Checkpoint method that says where it
// runs. A signal that runs at CheckpointRequest runs on every signed-in
// request, so it must be cheap.
//
//	// UntrustedNetwork is a sign in from the guest network.
//	type UntrustedNetwork struct{}
//
//	func (UntrustedNetwork) Assess(a *keyring.Assessment) (*keyring.Finding, error) {
//		if a.Request.Header.Get("X-Network") != "guest" {
//			return nil, nil
//		}
//
//		return &keyring.Finding{Signal: "untrusted_network", Score: 30, Reason: "Signing in from the guest network."}, nil
//	}
type Signal interface {
	Assess(a *Assessment) (*Finding, error)
}

// checkpointsOf is where a signal runs: where it says, or at sign in.
func checkpointsOf(signal Signal) []Checkpoint {
	if placed, ok := signal.(interface{ Checkpoints() []Checkpoint }); ok {
		return placed.Checkpoints()
	}

	return []Checkpoint{CheckpointLogin}
}

// Assessment is what signals get to look at, as the PHP package's
// Assessment. Keyring makes them; for running the signals yourself, make
// one with [Keyring.NewAssessment] or [Keyring.AssessmentOf].
type Assessment struct {
	Checkpoint Checkpoint
	Request    *web.Request
	// User is the user, a pointer to the application's user type.
	User any
	// Attempt is the sign in, at CheckpointLogin: what it has proved so
	// far, and the browser's device once it's been looked for. Nil on a
	// signed-in request.
	Attempt *Attempt
	// Session is the session's record, on a signed-in request, or nil.
	Session *RecordedSession

	owner   account
	keyring assessor
}

// RecordedSession is a signed-in session's record as a signal sees it.
type RecordedSession struct {
	// IP and UserAgent are the address and browser the record last noted,
	// as Keyring keeps them, or nil.
	IP        *string
	UserAgent *string
	// DeviceID is the device it's on, or nil.
	DeviceID        *string
	AuthenticatedAt time.Time
	LastActivityAt  time.Time
	Remembered      bool
	// Impersonated is whether someone else is signed in as the user.
	Impersonated bool
}

// assessor is what the built-in signals need of Keyring for an assessment.
type assessor interface {
	Config() Config
	locationOfRequest(r *web.Request) Location
	describeDevice(ctx context.Context, agent string) string
	recordedIP(r *web.Request) *string
}

// Location is where the request seems to come from, as [Devices.Locator]
// says, looked for once per request, or nil.
func (a *Assessment) Location() Location {
	if a.keyring == nil || a.Request == nil {
		return nil
	}

	return a.keyring.locationOfRequest(a.Request)
}

func (a *Assessment) recordedIP() *string {
	if a.Request == nil {
		return nil
	}
	if a.keyring != nil {
		return a.keyring.recordedIP(a.Request)
	}

	return recordedIP(a.Request)
}

// IsNewDevice reports whether the sign in comes from a browser the account
// hasn't signed in from: only at sign in, once the device was looked for
// and none was found.
func (a *Assessment) IsNewDevice() bool {
	return a.Attempt != nil && a.Attempt.IsNewDevice()
}

func (a *Assessment) config() Config {
	if a.keyring == nil {
		return Config{}
	}

	return a.keyring.Config()
}

// RiskSignals adds signals to the ones Keyring runs, as the PHP package's
// Keyring::risk()->push(): none until the application adds some. They run
// in the order added. See [Signal], and the built-in ones: [NewDevice],
// [NewCountry], [ImpossibleTravel], [RepeatedFactorFailures],
// [SuccessAfterFailures], [CredentialStuffing], [InactiveAccount],
// [RecentlyChangedRecovery], [SessionFingerprintChanged] and
// [BreachedPassword]. Add them before Register: it panics after, as
// [Keyring.Pipeline] does, since requests already being served read them.
func (k *Keyring[U]) RiskSignals(signals ...Signal) *Keyring[U] {
	if k.registered {
		panic("keyring: RiskSignals was called after Register: add the signals before the application boots")
	}
	k.riskSignals = append(k.riskSignals, signals...)

	return k
}

// RespondToRisk decides what to do about what the signals found, as the
// PHP package's Keyring::risk()->respond(), in place of Keyring's own
// answer (see [Signal]). Whatever it answers at sign in, no session is
// signed out (RevokeSessions is dropped). Set it before Register: it
// panics after, as [Keyring.Pipeline] does.
//
//	k.RespondToRisk(func(ctx context.Context, risk *keyring.Risk, at keyring.Checkpoint) keyring.Action {
//		if risk.Level >= keyring.RiskHigh {
//			return keyring.Action{Deny: true, LockFor: time.Hour, Notify: true}
//		}
//
//		return keyring.DefaultRiskResponse(risk)
//	})
func (k *Keyring[U]) RespondToRisk(respond func(ctx context.Context, risk *Risk, at Checkpoint) Action) *Keyring[U] {
	if k.registered {
		panic("keyring: RespondToRisk was called after Register: set the answer before the application boots")
	}
	k.riskResponder = respond

	return k
}

// SignalsAt are the signals that run at a checkpoint, in their order, as
// the PHP package's RiskEngine::signalsFor().
func (k *Keyring[U]) SignalsAt(checkpoint Checkpoint) []Signal {
	var at []Signal
	for _, signal := range k.riskSignals {
		if slices.Contains(checkpointsOf(signal), checkpoint) {
			at = append(at, signal)
		}
	}

	return at
}

// NewAssessment is what the signals get to look at for user at
// checkpoint, as the PHP package's new Assessment($checkpoint, $request,
// $user): for running them yourself with [Keyring.Assess], on a request
// of your own. Set its Attempt or Session as need be. Inside a pipeline
// step, [Keyring.AssessmentOf] brings the attempt.
func (k *Keyring[U]) NewAssessment(r *web.Request, user *U, checkpoint Checkpoint) *Assessment {
	return &Assessment{Checkpoint: checkpoint, Request: r, User: user, owner: accountOf(k.config, user), keyring: k}
}

// AssessmentOf is what the signals get to look at at sign in, from a
// pipeline step's context: the attempt, with the browser's device as
// StepResolveDevice (or the step in its place) left it, as the PHP
// package's AssessRisk builds its assessment. For a step that replaces
// StepAssessRisk, only when c.Attempt.Purpose is [PurposeLogin] and
// c.Attempt.Risk is nil, as Keyring's own step runs: run [Keyring.Assess]
// on it, then [Keyring.Enforce], and set the attempt's Risk and StepUp,
// failing the step for Deny. Without that check the signals run, and their
// answer is carried out, again for every answer at the challenge page and
// for every confirm.
func (k *Keyring[U]) AssessmentOf(r *web.Request, c *StepContext[U]) *Assessment {
	a := k.NewAssessment(r, c.User, CheckpointLogin)
	seen := c.Attempt
	a.Attempt = &seen

	return a
}

// Assess runs the signals of the assessment's checkpoint, one after
// another, as the PHP package's RiskEngine::assess(), and returns what
// they found. A signal's error is returned.
func (k *Keyring[U]) Assess(a *Assessment) (*Risk, error) {
	var findings []Finding
	for _, signal := range k.SignalsAt(a.Checkpoint) {
		found, err := signal.Assess(a)
		if err != nil {
			return nil, err
		}
		if found != nil {
			findings = append(findings, *found)
		}
	}

	return NewRisk(findings, k.config.Risk.Levels), nil
}

// decide is what to do about the risk: the application's answer, or
// Keyring's own. A sign in hasn't proved who's behind it, so it never
// signs anyone out, as the PHP package's RiskEngine::decide().
func (k *Keyring[U]) decide(ctx context.Context, risk *Risk, checkpoint Checkpoint) Action {
	action := DefaultRiskResponse(risk)
	if k.riskResponder != nil {
		action = k.riskResponder(ctx, risk, checkpoint)
	}
	if checkpoint == CheckpointLogin {
		action.RevokeSessions = false
	}

	return action
}

// DefaultRiskResponse is Keyring's own answer to a risk, as the PHP
// package's RiskEngine::defaultResponse(): by level, with some findings
// answered whatever they scored (see [Signal]).
func DefaultRiskResponse(risk *Risk) Action {
	var action Action
	switch {
	case risk == nil:
	case risk.Level == RiskMedium:
		action = Action{StepUp: true}
	case risk.Level == RiskHigh:
		action = Action{StepUp: true, Notify: true}
	case risk.Level == RiskCritical:
		action = Action{Deny: true, Reauthenticate: true, RevokeSessions: true, Notify: true}
	}

	if risk.Has(FindingSuccessAfterFailures) || risk.Has(FindingInactiveAccount) || risk.Has(FindingCredentialStuffing) {
		action.Notify = true
	}
	if risk.Has(FindingBreachedPassword) {
		action.ChangePassword = true
	}

	return action
}

// Enforce decides what to do about the risk and carries out the parts that
// don't depend on where it was assessed, as the PHP package's
// RiskEngine::enforce(): announces it ([RiskAssessed], which the security
// log has as risk_ and the action's name, and which emails the owner for
// Notify), signs out everywhere (never at sign in), locks, and holds the
// user for a new password. Denying, stepping up and signing the session
// out are the caller's, by the Action it returns: in a pipeline step, fail
// the step for Deny and set the attempt's StepUp. A nil risk is taken as
// one where nothing was found.
func (k *Keyring[U]) Enforce(ctx context.Context, user *U, risk *Risk, checkpoint Checkpoint) (Action, error) {
	if risk == nil {
		risk = NewRisk(nil, k.config.Risk.Levels)
	}
	action := k.decide(ctx, risk, checkpoint)
	owner := accountOf(k.config, user)

	if action.DoesSomething() {
		if err := event.Dispatch(ctx, RiskAssessed[U]{User: user, Risk: risk, Action: action, Checkpoint: checkpoint}); err != nil {
			return action, err
		}
	}

	if action.RevokeSessions {
		if _, err := k.signOutEverywhere(ctx, user, "", reasonRisk); err != nil {
			return action, err
		}
	}

	if action.LockFor > 0 {
		// Like revoking sessions, a sign in may not cost the owner their
		// trusted devices: the lock already refuses every sign in.
		if checkpoint != CheckpointLogin {
			if err := k.distrustDevices(ctx, owner, nil); err != nil {
				return action, err
			}
		}
		if err := k.lockForRisk(ctx, owner, action.LockFor); err != nil {
			return action, err
		}
	}

	// Evidence about the password holds whoever has it, the owner
	// included, so this is safe to act on from a sign in too.
	if action.ChangePassword {
		var signals []string
		for _, finding := range risk.Findings {
			signals = append(signals, finding.Signal)
		}
		if _, err := k.RequirePasswordChange(ctx, user, strings.Join(signals, ", ")); err != nil {
			return action, err
		}
	}

	return action, nil
}

// riskLockKey is where an account's risk lock is kept, as the PHP
// package's RiskLocks::key(): by the user's type as well as the ID, since
// two user models can have the same IDs, hashed so it stays short.
func riskLockKey(owner account) string {
	sum := sha1.Sum([]byte(owner.kind + "|" + strconv.FormatInt(owner.id, 10)))

	return "keyring:risk-lock:" + hex.EncodeToString(sum[:])
}

// riskStore is the store risk locks are kept in (Risk.Store), or nil for
// the default store.
func (k *Keyring[U]) riskStore() *cache.Cache {
	if k.config.Risk.Store == "" {
		return nil
	}

	return cache.Use(k.config.Risk.Store)
}

// lockForRisk refuses the account's sign ins for this long, as the PHP
// package's RiskLocks::lock().
func (k *Keyring[U]) lockForRisk(ctx context.Context, owner account, d time.Duration) error {
	if store := k.riskStore(); store != nil {
		return store.Put(ctx, riskLockKey(owner), true, d)
	}

	return cache.Put(ctx, riskLockKey(owner), true, d)
}

// riskLocked reports whether the account is under a risk lock, as the PHP
// package's RiskLocks::locked().
func (k *Keyring[U]) riskLocked(ctx context.Context, owner account) (bool, error) {
	if store := k.riskStore(); store != nil {
		return store.Has(ctx, riskLockKey(owner))
	}

	return cache.Has(ctx, riskLockKey(owner))
}

// liftRiskLock lifts the account's risk lock, if it has one, as the PHP
// package's RiskLocks::unlock(): a password reset does, so a lock can't
// keep the owner out for good.
func (k *Keyring[U]) liftRiskLock(ctx context.Context, owner account) error {
	if store := k.riskStore(); store != nil {
		return store.Forget(ctx, riskLockKey(owner))
	}

	return cache.Forget(ctx, riskLockKey(owner))
}

// IsRiskLocked reports whether the user is under a risk lock: what
// StepEnsureNotRiskLocked refuses a sign in for, and what a step that
// dangerously replaces it looks at.
func (k *Keyring[U]) IsRiskLocked(ctx context.Context, user *U) (bool, error) {
	return k.riskLocked(ctx, accountOf(k.config, user))
}

// Unlock lets a user who's been locked out try again without resetting
// their password, from a support tool say, as the PHP package's
// Keyring::unlock($user): lifts their risk lock, and clears the limits on
// the factors that can start a sign in ([Keyring.ClearAccount]), as a
// completed password reset does. A second factor's stay. Check who's
// asking first: nothing here does.
func (k *Keyring[U]) Unlock(ctx context.Context, user *U) error {
	lifted := k.liftRiskLock(ctx, accountOf(k.config, user))

	return errors.Join(lifted, k.ClearAccount(ctx, user))
}

// UnlockFactor lets a user try one factor again, as the PHP package's
// Keyring::unlock($user, $factor): its limits start over, so a second
// factor refused for too many failures in a row works again, which nothing
// else short of removing it brings back. A factor that can start a sign in
// shares its limits with the others that can, so they're all cleared, as
// [Keyring.ClearAccount] clears them. The risk lock stays. Returns an
// error if the application has no factor with that key. Check who's asking
// first: nothing here does, and for a second factor that's the only thing
// between whoever has the password and another round of guesses.
func (k *Keyring[U]) UnlockFactor(ctx context.Context, user *U, factor string) error {
	if user == nil {
		return errNoUser
	}
	if !k.registersFactor(factor) {
		return fmt.Errorf("keyring: no [%s] factor to unlock", factor)
	}

	return k.clearFactor(ctx, user, factor)
}
