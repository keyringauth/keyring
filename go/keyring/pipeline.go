package keyring

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"

	laravel "go.laravel.com"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// The steps a verification runs through, as the PHP package's
// Keyring::pipeline() and Keyring\Pipeline\Steps. Every verification, a
// sign in's first factor (a password or a passkey alone), an answer on the
// challenge page and an answer on the confirm page, runs these in order:
//
//   - StepEnsureNotThrottled checks the factor's rate limits and locks out
//     repeated failures.
//   - StepVerifyFactor identifies the user for a first factor and checks
//     the proof. A failure stops it.
//   - StepResolveDevice notes the browser's device, for the policy and the
//     risk signals.
//   - StepEnsureNotRiskLocked refuses a user under a risk lock.
//   - StepAssessRisk runs the risk signals once per sign in.
//   - StepDetermineRequirement asks the policy what the user must prove,
//     and refuses an account with a sign-in method Keyring can't check.
//   - StepCompleteAttempt signs the user in, or confirms them, once the
//     requirement is met, or keeps the attempt for the challenge page.
//
// An application adds steps of its own with [Keyring.Pipeline], and may
// replace or remove StepResolveDevice and StepAssessRisk. The others are
// what Keyring's guarantees rest on: Replace or Remove on one stops the
// application booting. To take StepEnsureNotRiskLocked or
// StepDetermineRequirement out anyway, use [Steps.DangerouslyReplace] or
// [Steps.DangerouslyRemove]: Keyring logs a warning as it boots, and
// [Keyring.DangerouslyChangedSteps] lists the step, for a test to
// acknowledge. A replacement for the requirement sets
// [StepContext.Requirement] (from [Keyring.RequirementFor], say); a sign in
// whose replacement sets none is asked of the policy as Keyring asks it.
// StepEnsureNotThrottled, StepVerifyFactor and StepCompleteAttempt can't be
// taken out even dangerously: they're fixed places in Keyring's own code
// around the steps.
//
// A step of the application's own runs once the proof is right, between
// StepVerifyFactor and StepCompleteAttempt. Failing it ([StepContext.Fail])
// answers as a wrong proof would, and counts toward the rate limits as one
// does, without saying the factor failed (FactorFailed): it was right.
// Every verification runs the steps, a confirm's answers too, so a step
// that's only for a sign in looks at [Attempt.Purpose].
//
// Before a verification completes the attempt, Keyring checks that the
// risk lock was looked at for it ([StepContext.RiskLockChecked]), unless
// its step was dangerously changed. If not, as when a step of the
// application's own took the mark back, it logs an error, dispatches
// [VerificationRefused] (verification_refused in the security log) and
// refuses it as a wrong proof, as the PHP package's CompleteAttempt does.
//
// A risk lock refuses only a sign in (its first factor and its second
// factors alike), never a confirm, and the risk signals run once per sign
// in, for its first factor: see [Signal].

// The names of Keyring's own steps, which [Steps.Before], [Steps.After],
// [Steps.Replace] and [Steps.Remove] find them by.
const (
	// StepEnsureNotThrottled checks the factor's rate limits. Mandatory.
	StepEnsureNotThrottled = "EnsureNotThrottled"
	// StepVerifyFactor checks the proof. Mandatory.
	StepVerifyFactor = "VerifyFactor"
	// StepResolveDevice notes the browser's device.
	StepResolveDevice = "ResolveDevice"
	// StepEnsureNotRiskLocked refuses a user under a risk lock. Mandatory.
	StepEnsureNotRiskLocked = "EnsureNotRiskLocked"
	// StepAssessRisk runs the risk signals once per sign in.
	StepAssessRisk = "AssessRisk"
	// StepDetermineRequirement asks the policy what the user must prove.
	// Mandatory.
	StepDetermineRequirement = "DetermineRequirement"
	// StepCompleteAttempt signs the user in or confirms them. Mandatory.
	StepCompleteAttempt = "CompleteAttempt"
)

// mandatorySteps are the security checks Replace and Remove refuse to
// touch, as the PHP package's Steps::MANDATORY.
var mandatorySteps = []string{StepEnsureNotThrottled, StepVerifyFactor, StepEnsureNotRiskLocked, StepDetermineRequirement, StepCompleteAttempt}

// fixedSteps are the mandatory checks that are fixed places in Keyring's
// own code rather than steps it runs, so not even DangerouslyReplace and
// DangerouslyRemove take them out, each with why.
var fixedSteps = map[string]string{
	StepEnsureNotThrottled: "its rate limits are asked before the proof is checked and settled by how the verification went, around everything after it, which a step that runs once can't do",
	StepVerifyFactor:       "it identifies the user and checks the proof, before there's anyone for a step to run for",
	StepCompleteAttempt:    "it signs the user in or confirms them, with Keyring's own session, remember me and device handling",
}

// Step is a step of the application's own in the verification pipeline,
// as a PHP pipeline step's handle(). Handle looks at the verification, and
// changes it if need be: its [StepContext.Attempt] is what the policy is
// asked about after it. [StepContext.Fail] refuses the verification as a
// wrong proof; an error fails it with that error.
//
// A step is found by its name: its type's name without its package, as the
// PHP package names a step by its class, unless it has a Name() string
// method.
type Step[U any] interface {
	Handle(r *web.Request, c *StepContext[U]) error
}

// StepContext is what travels through the steps, as the PHP package's
// Context: the user, the factor that was just proved, the attempt as the
// policy sees it, and the requirement once StepDetermineRequirement has
// asked for it.
type StepContext[U any] struct {
	// User is who the verification is for.
	User *U
	// Factor is the key of the factor that was just proved, such as
	// password.
	Factor string
	// Identifying is whether the factor also identified the user, as a
	// sign in's first does.
	Identifying bool
	// Attempt is the attempt, with what was just proved among its
	// verifications. A step that runs its own risk check sets its Risk and
	// StepUp here, before StepDetermineRequirement (see
	// [Keyring.AssessmentOf]): both are kept with a sign in that goes on to
	// the challenge page, so its answers see them too. As Keyring's own
	// StepAssessRisk, it should run only when Purpose is [PurposeLogin] and
	// Risk is still nil, or it runs again on every answer and on confirms.
	Attempt Attempt
	// Requirement is what the user must prove, once
	// StepDetermineRequirement has run: a sign in's from the policy, a
	// confirm's what it was started with.
	Requirement *Requirement
	// RiskLockChecked is whether the risk lock was looked at for this
	// verification: StepEnsureNotRiskLocked sets it, and so does a step
	// that dangerously replaces it. A verification that gets through the
	// steps without it is refused (see [VerificationRefused]), unless that
	// step was dangerously changed.
	RiskLockChecked bool

	failed bool
	// errorKey is the field a refusal is reported on.
	errorKey string
	owner    account
}

// Fail refuses the verification as a wrong proof is refused, as the PHP
// package's $context->fail(): the generic error, counted toward the rate
// limits as a wrong proof.
func (c *StepContext[U]) Fail() {
	c.failed = true
}

// Failed reports whether a step refused the verification.
func (c *StepContext[U]) Failed() bool {
	return c.failed
}

// stepEntry is one step: one of Keyring's own (step nil), or one of the
// application's.
type stepEntry[U any] struct {
	name string
	step Step[U]
}

// Steps are the ordered steps, as the PHP package's Steps: change them in
// the function given to [Keyring.Pipeline], each method returning the
// changed steps. A change Keyring refuses, naming a step that isn't there,
// touching a mandatory one without Dangerously, or putting one of the
// application's own outside the steps it can run in, stops the application
// booting with the reason.
type Steps[U any] struct {
	entries   []stepEntry[U]
	refused   []string
	dangerous []string
}

// defaultSteps are Keyring's own steps, in order.
func defaultSteps[U any]() Steps[U] {
	var steps Steps[U]
	for _, name := range []string{StepEnsureNotThrottled, StepVerifyFactor, StepResolveDevice, StepEnsureNotRiskLocked, StepAssessRisk, StepDetermineRequirement, StepCompleteAttempt} {
		steps.entries = append(steps.entries, stepEntry[U]{name: name})
	}

	return steps
}

// Before puts steps just before the step named existing.
func (s Steps[U]) Before(existing string, steps ...Step[U]) Steps[U] {
	return s.insert(existing, 0, steps)
}

// After puts steps just after the step named existing.
func (s Steps[U]) After(existing string, steps ...Step[U]) Steps[U] {
	return s.insert(existing, 1, steps)
}

// Replace puts step in place of the step named existing, which mustn't be
// mandatory.
func (s Steps[U]) Replace(existing string, step Step[U]) Steps[U] {
	s = s.clone()
	index, found := s.indexOf(existing)
	if !found || s.refuseMandatory(existing) {
		return s
	}

	s.entries[index] = stepEntry[U]{name: stepName(step), step: step}
	s.checkPlaced(index)

	return s
}

// Remove takes out the step named existing, which mustn't be mandatory.
func (s Steps[U]) Remove(existing string) Steps[U] {
	s = s.clone()
	index, found := s.indexOf(existing)
	if !found || s.refuseMandatory(existing) {
		return s
	}

	s.entries = slices.Delete(s.entries, index, index+1)

	return s
}

// DangerouslyReplace puts step in place of the step named existing even if
// it's mandatory, giving up the check it performs, as the PHP package's
// dangerouslyReplace(). Keyring logs a warning as it boots, and
// [Keyring.DangerouslyChangedSteps] lists existing for a test to
// acknowledge. StepEnsureNotThrottled, StepVerifyFactor and
// StepCompleteAttempt are refused even here: they aren't steps Keyring runs
// in order, but fixed places in its own code around them.
func (s Steps[U]) DangerouslyReplace(existing string, step Step[U]) Steps[U] {
	s = s.clone()
	index, found := s.indexOf(existing)
	if !found || s.refuseFixed(existing) {
		return s
	}

	s.entries[index] = stepEntry[U]{name: stepName(step), step: step}
	s.dangerous = append(s.dangerous, existing)
	s.checkPlaced(index)

	return s
}

// DangerouslyRemove takes out the step named existing even if it's
// mandatory, giving up the check it performs, as the PHP package's
// dangerouslyRemove(). As [Steps.DangerouslyReplace], and refused for the
// same steps.
func (s Steps[U]) DangerouslyRemove(existing string) Steps[U] {
	s = s.clone()
	index, found := s.indexOf(existing)
	if !found || s.refuseFixed(existing) {
		return s
	}

	s.entries = slices.Delete(s.entries, index, index+1)
	s.dangerous = append(s.dangerous, existing)

	return s
}

// Names is the steps' names, in order, as the PHP package's
// Keyring::steps().
func (s Steps[U]) Names() []string {
	names := make([]string, 0, len(s.entries))
	for _, entry := range s.entries {
		names = append(names, entry.name)
	}

	return names
}

// DangerouslyChanged is the steps taken out with DangerouslyReplace or
// DangerouslyRemove, in the order they were.
func (s Steps[U]) DangerouslyChanged() []string {
	return slices.Clone(s.dangerous)
}

// clone is a copy the changes can't reach the original through.
func (s Steps[U]) clone() Steps[U] {
	return Steps[U]{entries: slices.Clone(s.entries), refused: slices.Clone(s.refused), dangerous: slices.Clone(s.dangerous)}
}

func (s Steps[U]) insert(existing string, offset int, steps []Step[U]) Steps[U] {
	s = s.clone()
	index, found := s.indexOf(existing)
	if !found {
		return s
	}

	at := index + offset
	for i, step := range steps {
		s.entries = slices.Insert(s.entries, at+i, stepEntry[U]{name: stepName(step), step: step})
		s.checkPlaced(at + i)
	}

	return s
}

func (s *Steps[U]) indexOf(name string) (int, bool) {
	index := slices.IndexFunc(s.entries, func(entry stepEntry[U]) bool { return entry.name == name })
	if index < 0 {
		s.refused = append(s.refused, fmt.Sprintf("Step [%s] is not in the pipeline.", name))

		return 0, false
	}

	return index, true
}

func (s *Steps[U]) refuseMandatory(name string) bool {
	if !slices.Contains(mandatorySteps, name) {
		return false
	}

	if why, fixed := fixedSteps[name]; fixed {
		s.refused = append(s.refused, fmt.Sprintf("Step [%s] is mandatory: without it a security check stops running. It can't be replaced or removed here, even dangerously: %s.", name, why))
	} else {
		s.refused = append(s.refused, fmt.Sprintf("Step [%s] is mandatory: without it a security check stops running. Use DangerouslyReplace() or DangerouslyRemove() if you really mean to give that check up.", name))
	}

	return true
}

func (s *Steps[U]) refuseFixed(name string) bool {
	why, fixed := fixedSteps[name]
	if fixed {
		s.refused = append(s.refused, fmt.Sprintf("Step [%s] can't be dangerously replaced or removed here: %s.", name, why))
	}

	return fixed
}

// checkPlaced refuses a step of the application's own anywhere but once
// the proof is right and before the attempt completes: Keyring's own code
// would never reach it there, so it's refused rather than skipped.
func (s *Steps[U]) checkPlaced(index int) {
	position := func(name string) int {
		return slices.IndexFunc(s.entries, func(entry stepEntry[U]) bool { return entry.name == name })
	}
	verify, complete := position(StepVerifyFactor), position(StepCompleteAttempt)
	if verify < 0 || complete < 0 {
		return
	}

	if index <= verify || index >= complete {
		s.refused = append(s.refused, fmt.Sprintf("Step [%s] can't run before %s or after %s: the application's own steps run between them.", s.entries[index].name, StepVerifyFactor, StepCompleteAttempt))
	}
}

// between is the steps that run once the proof is right, before the
// attempt completes.
func (s Steps[U]) between() []stepEntry[U] {
	from := slices.IndexFunc(s.entries, func(entry stepEntry[U]) bool { return entry.name == StepVerifyFactor }) + 1
	to := slices.IndexFunc(s.entries, func(entry stepEntry[U]) bool { return entry.name == StepCompleteAttempt })
	if to < 0 {
		to = len(s.entries)
	}

	return s.entries[from:to]
}

// stepName is a step's name: its own, or its type's without its package or
// type arguments.
func stepName[U any](step Step[U]) string {
	if named, ok := step.(interface{ Name() string }); ok {
		return named.Name()
	}
	if step == nil {
		return "<nil>"
	}

	t := reflect.TypeOf(step)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	name, _, _ := strings.Cut(t.Name(), "[")

	return name
}

// Pipeline changes the steps a verification goes through, as the PHP
// package's Keyring::pipeline(): change receives the steps as they are,
// Keyring's own and any earlier change's, and returns them changed.
//
//	k.Pipeline(func(steps keyring.Steps[models.User]) keyring.Steps[models.User] {
//		return steps.After(keyring.StepResolveDevice, RefuseGuestNetwork{})
//	})
//
// A change Keyring refuses stops Register with the reason. The pipeline is
// built as Keyring registers, so Pipeline panics after Register: a change
// then would never run.
func (k *Keyring[U]) Pipeline(change func(steps Steps[U]) Steps[U]) *Keyring[U] {
	if k.registered {
		panic("keyring: Pipeline was called after Register: change the pipeline before the application boots")
	}
	k.pipelineChanges = append(k.pipelineChanges, change)

	return k
}

// StepNames is the steps' names, in order, as the PHP package's
// Keyring::steps(): as Register built them, or before it, as the changes
// so far make them.
func (k *Keyring[U]) StepNames() []string {
	return k.currentSteps().Names()
}

// DangerouslyChangedSteps is the steps the application took out with
// DangerouslyReplace or DangerouslyRemove, as the PHP package's
// Keyring::dangerouslyChangedSteps(), for a test to acknowledge: as
// Register built them, or before it, as the changes so far make them.
func (k *Keyring[U]) DangerouslyChangedSteps() []string {
	return k.currentSteps().DangerouslyChanged()
}

// currentSteps are the steps Register built, or before it the steps the
// changes so far make, as the PHP package works them out when asked.
func (k *Keyring[U]) currentSteps() Steps[U] {
	if k.registered {
		return k.steps
	}
	steps, _ := k.buildSteps()

	return steps
}

// buildSteps is the pipeline as the application changed it, or the
// changes refused. A change that returns steps without one of Keyring's
// mandatory steps, other than one it dangerously changed, as a Steps[U]{}
// of its own would, is refused too: every verification would otherwise
// be refused at the final gate, or go without the check.
func (k *Keyring[U]) buildSteps() (Steps[U], error) {
	steps := defaultSteps[U]()
	for _, change := range k.pipelineChanges {
		steps = change(steps)
	}
	names := steps.Names()
	for _, name := range mandatorySteps {
		if !slices.Contains(names, name) && !slices.Contains(steps.dangerous, name) {
			steps.refused = append(steps.refused, fmt.Sprintf("Step [%s] is missing: change the steps the pipeline gives you and return them, rather than steps of your own.", name))
		}
	}
	if len(steps.refused) > 0 {
		return steps, fmt.Errorf("keyring: the pipeline can't be changed so: %s", strings.Join(steps.refused, " "))
	}

	return steps, nil
}

// warnDangerouslyChanged logs a warning for each step the application
// dangerously changed, as the PHP package's Keyring::pipeline() does:
// once, as Keyring boots.
func warnDangerouslyChanged(dangerous []string) {
	var warned []string
	for _, step := range dangerous {
		if slices.Contains(warned, step) {
			continue
		}
		warned = append(warned, step)
		slog.Default().Warn("Keyring's ["+step+"] pipeline step was dangerously removed or replaced, so the security check it performs is off.", slog.Group(logGroup, slog.String("step", step)))
	}
}

// runSteps runs the steps between a right proof and completing the
// attempt, in order, and returns the requirement the attempt goes by: for
// a sign in the one StepDetermineRequirement decided, else the one it was
// started with, else the policy's; for a confirm the one it was started
// with (stored). Nil when a step failed it, or the final gate refused it,
// which the caller answers as a wrong proof without saying the factor
// failed: it was right.
//
// authenticators are the user's as they are now, which the requirement is
// decided from.
func (k *Keyring[U]) runSteps(r *web.Request, c *StepContext[U], u userKeyring, stored *requirement, confirms confirmsKind) (*requirement, error) {
	login := c.Attempt.Purpose == purposeLogin
	// What was proved, as the caller goes by it whatever a step does to
	// the context's copy.
	proved := c.Attempt.verifications()
	decided := false

	for _, entry := range k.steps.between() {
		switch {
		case entry.step != nil:
			if err := entry.step.Handle(r, c); err != nil {
				return nil, err
			}
		case entry.name == StepResolveDevice:
			// Once per attempt, and none without devices, as the PHP
			// package's ResolveDevice.
			if !c.Attempt.DeviceResolved() {
				device, err := k.deviceOf(r, c.owner)
				if err != nil {
					return nil, err
				}
				c.Attempt.ResolveDevice(device)
			}
		case entry.name == StepEnsureNotRiskLocked:
			// A sign in, its second factors too, for an account a risk
			// response locked is refused as a wrong proof, as the PHP
			// package's EnsureNotRiskLocked. A confirm isn't: the session
			// is signed in already.
			c.RiskLockChecked = true
			if login {
				locked, err := k.riskLocked(r, c.owner)
				if err != nil {
					return nil, err
				}
				if locked {
					c.Fail()
				}
			}
		case entry.name == StepAssessRisk:
			// Once per sign in, as the PHP package's AssessRisk: the
			// signals run for its first factor, and what they found is kept
			// on the attempt for the answers at the challenge page.
			if login && c.Attempt.Risk == nil {
				if err := k.assessSignIn(r, c); err != nil {
					return nil, err
				}
			}
		case entry.name == StepDetermineRequirement:
			if confirms != confirmsTakeAway {
				if err := k.refuseUnregistered(r, c.User, u, c.errorKey); err != nil {
					return nil, err
				}
			}
			decided = true
			if login || stored == nil {
				c.Requirement = &Requirement{k.signInRequirement(r, c.User, c.Attempt, u)}
			} else {
				c.Requirement = &Requirement{*stored}
			}
		}

		if c.failed {
			return nil, nil
		}
	}

	// For a sign in the step's, else the one it was started with; for a
	// confirm the one it was started with, else the step's.
	var set *requirement
	if c.Requirement != nil {
		asked := c.Requirement.internal()
		set = &asked
	}
	required := stored
	if login && set != nil || required == nil {
		required = set
	}
	// StepDetermineRequirement taken out dangerously: an account Keyring
	// can't check all of is still refused, and with nothing set in its
	// place the policy is asked as Keyring asks it.
	if !decided && confirms != confirmsTakeAway {
		if err := k.refuseUnregistered(r, c.User, u, c.errorKey); err != nil {
			return nil, err
		}
	}
	if required == nil {
		asked := k.signInRequirement(r, c.User, c.Attempt, u)
		required = &asked
	}

	// Only an attempt this completes meets the final gate, as the PHP
	// package's CompleteAttempt saves one that isn't for the challenge page
	// first: the steps run again for every answer there, so the answer
	// that completes it is checked then.
	met := required.isMetBy(proved)
	if confirms != confirmsNone {
		met = confirming{u}.isMet(*required, proved, confirms)
	}
	if !met {
		return required, nil
	}
	if skipped := k.skippedChecks(c); len(skipped) > 0 {
		slog.Default().ErrorContext(r, "Keyring refused to complete a verification because these steps did not run before it: "+strings.Join(skipped, ", "), slog.Group(logGroup, slog.String("factor", c.Factor)))
		if err := event.Dispatch(r, VerificationRefused[U]{User: c.User, Purpose: c.Attempt.Purpose, Factor: c.Factor, Skipped: skipped}); err != nil {
			return nil, err
		}

		return nil, nil
	}

	return required, nil
}

// skippedChecks is the final gate, as the PHP package's
// CompleteAttempt::skippedChecks(): however the steps were arranged, the
// checks they make must have been made for this verification, unless their
// step was dangerously changed. The PHP package's also checks that the
// rate limits were asked and the proof was checked: here both are fixed
// places in Keyring's code before the steps run at all.
func (k *Keyring[U]) skippedChecks(c *StepContext[U]) []string {
	var skipped []string
	if !c.RiskLockChecked && !slices.Contains(k.steps.dangerous, StepEnsureNotRiskLocked) {
		skipped = append(skipped, StepEnsureNotRiskLocked)
	}

	return skipped
}

// refuseUnregistered refuses an account with an authenticator of a factor
// Keyring for Go can't check, with the unavailable 422 on field, as the
// PHP package's DetermineRequirement refuses it: skipping it would let less
// through. The account is reported each time.
func (k *Keyring[U]) refuseUnregistered(ctx context.Context, user *U, u userKeyring, field string) error {
	factors := u.unregistered()
	if len(factors) == 0 {
		return nil
	}
	laravel.Report(ctx, fmt.Errorf("keyring: user %d has authenticators of factors Keyring for Go doesn't have yet: %s", idOf(user), strings.Join(factors, ", ")))

	return unavailable(field)
}

// assessSignIn is the StepAssessRisk step, as the PHP package's
// AssessRisk: the signals run, what they found is noted on the attempt,
// with whether it asked for another factor, and what's to be done about
// it is carried out. One that denies the sign in fails the step.
func (k *Keyring[U]) assessSignIn(r *web.Request, c *StepContext[U]) error {
	found, err := k.Assess(k.AssessmentOf(r, c))
	if err != nil {
		return err
	}
	action, err := k.Enforce(r, c.User, found, CheckpointLogin)
	if err != nil {
		return err
	}

	c.Attempt.Risk = found
	c.Attempt.StepUp = action.StepUp
	if action.Deny {
		c.Fail()
	}

	return nil
}
