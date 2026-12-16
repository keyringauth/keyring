package keyring

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// PrimaryFactor is a first factor of the application's own, as a PHP
// PrimaryFactor class given to Keyring::factors(): a factor that starts a
// sign in by finding the user itself, such as a partner service's callback
// whose one-time token names the account. Give it to Keyring with
// [Keyring.AddPrimaryFactor]. It signs in at POST /login/{key}, and with
// [Keyring.Attempt] from a route of the application's own, through what
// the password and passkeys go through: the rate limits, the pipeline with
// the application's own steps, risk and the policy, which may still ask
// for a second factor on the challenge page. The same events are
// dispatched, so the security log and the security emails have it too.
//
// Its proof is who it found, so it only ever starts a sign in: it's never
// offered on the challenge or confirm pages, as the PHP package's
// answersChallenges() returning false, and users don't add their own.
type PrimaryFactor[U any] struct {
	// Key is the factor's name, as the routes take it (/login/{key}) and
	// keyring_authenticators keeps its rows: lowercase letters, digits and
	// dashes, and none of Keyring's own or a code factor's.
	Key string
	// DefaultName is what Identify's user is shown with when it names no
	// row of the factor's own, such as "Partner".
	DefaultName string
	// Identifies finds who a request is for and checks their proof.
	Identifies IdentifiesUsers[U]
	// Categories are what its proofs prove ([Knowledge], [Possession],
	// [Inherence]): at least one, as the PHP package's categories().
	//
	// A row of the factor in keyring_authenticators proves them too, so
	// with [Possession] it counts as a second factor the account has:
	// the default policy (AAL2.Requirement().IfEnrolled()) then asks
	// every sign in for one, and RequireEnrollment sees one. The challenge
	// never asks for this factor, as it only starts a sign in, so an
	// account whose only possession is such a row is sent to a challenge
	// with nothing to ask it for. Give rows to a factor that proves Possession only
	// alongside another second factor, or keep its sign ins on no row of
	// their own (Identified.AuthenticatorID "").
	Categories []string
	// IdentifiedBy are the fields that name the user, as the PHP package's
	// identificationRules() keys: a refused sign in is reported on the
	// first, or on "code" when there are none. Among them, Config.Username
	// puts the sign in under the name's and its account's limits, as the
	// password's are, rather than the address's alone.
	IdentifiedBy []string
	// PhishingResistant says its proofs are bound to the site's origin,
	// as a WebAuthn key's are.
	PhishingResistant bool
	// DeviceBound says its secret can't leave the device it's on.
	DeviceBound bool
}

// IdentifiesUsers is what a [PrimaryFactor] does, as the PHP package's
// PrimaryFactor::identify() and verify(). It may also check the request's
// fields first ([ValidatesSignIns]), give a browser what it needs to start
// a sign in without a username ([DiscoversUsers]), and spend the time a
// proof takes when Keyring turns someone away without asking it
// ([Stalls]).
type IdentifiesUsers[U any] interface {
	// Identify is who the request is for, from what it sent, or nil when
	// it names nobody. Take the same time whether or not someone is found,
	// so the answer doesn't say which accounts exist. Keyring turns away
	// a user the application doesn't let sign in (or one whose address
	// isn't verified yet, where registration hides who has an account) as
	// if nobody was found.
	Identify(r *web.Request, input map[string]any) (*Identified[U], error)
	// Verify checks the proof in the request, for the authenticator it's
	// aimed at, straight after Identify found the user. A factor whose
	// proof is who Identify found, such as a partner's token, returns
	// true. Anything single use has to be used up here, so two requests
	// with the same proof can't both pass.
	Verify(r *web.Request, user *U, authenticator PrimaryAuthenticator, input map[string]any) (bool, error)
}

// ValidatesSignIns is what an [IdentifiesUsers] may also do: check the
// fields a sign in sent are there and well formed, refusing them with a
// *web.InputError, as the PHP package checks identificationRules() and
// rules(). Keyring calls it before anything else, the rate limits
// included, so a missing field gets the same answer whether or not the
// account is refused without saying so.
type ValidatesSignIns interface {
	Validate(r *web.Request, input map[string]any) error
}

// DiscoversUsers is what an [IdentifiesUsers] may also do: give the browser
// what it needs to start a sign in without a username, under "options" at
// GET /login/{key}/options, as the PHP package's
// DiscoverableFactor::loginOptions(). Keep what checking the answer needs
// in the session. Nil answers 404.
type DiscoversUsers interface {
	LoginOptions(r *web.Request) (any, error)
}

// Stalls is what an [IdentifiesUsers] may also do: spend the time Verify
// would, as the PHP package's stall(), when Keyring turns away whoever
// Identify found without looking at their proof, or a rate limit refuses
// without saying so. Without it nothing is spent, which is right when
// checking a proof costs next to nothing: Keyring's timebox evens out the
// rest.
type Stalls interface {
	Stall(ctx context.Context)
}

// Identified is who an [IdentifiesUsers] found, and the authenticator the
// request is aimed at.
type Identified[U any] struct {
	User *U
	// AuthenticatorID is one of the user's confirmed rows in
	// keyring_authenticators of this factor, or "" for none, as the PHP
	// package's Authenticator::virtual(). A row that isn't theirs, isn't of
	// this factor or isn't confirmed is answered as nobody found.
	AuthenticatorID string
}

// PrimaryAuthenticator is the authenticator a proof is checked against,
// as [IdentifiesUsers] Verify gets it.
type PrimaryAuthenticator struct {
	// ID is its row's ID, or "" for one with no row of its own.
	ID   string
	Name string
	// Secret is its secret, decrypted, for a row that has one.
	Secret *string
	// Meta is its row's meta, as stored, or nil.
	Meta *string
	// CredentialID is the row's credential_id, if it has one.
	CredentialID *string
}

// String hides the secret and meta.
func (a PrimaryAuthenticator) String() string {
	return fmt.Sprintf("keyring.PrimaryAuthenticator{ID: %q, Name: %q, [redacted]}", a.ID, a.Name)
}

// GoString hides them from %#v too.
func (a PrimaryAuthenticator) GoString() string {
	return a.String()
}

// AddPrimaryFactor gives Keyring a first factor of the application's own,
// as the PHP package's Keyring::factors() takes a PrimaryFactor class.
// Register refuses one that's misconfigured.
func (k *Keyring[U]) AddPrimaryFactor(factor PrimaryFactor[U]) *Keyring[U] {
	k.primaryFactors = append(k.primaryFactors, factor)

	return k
}

// primarySettings are what Keyring keeps of a primary factor of the
// application's own wherever only its key is read.
type primarySettings struct {
	key               string
	categories        []string
	phishingResistant bool
	deviceBound       bool
}

// settings are the factor's settings.
func (f PrimaryFactor[U]) settings() primarySettings {
	return primarySettings{key: f.Key, categories: slices.Clone(f.Categories), phishingResistant: f.PhishingResistant, deviceBound: f.DeviceBound}
}

// field is where a refused sign in is reported, as the PHP package's
// Context::errorKey(): the first field that names the user, or "code".
func (f PrimaryFactor[U]) field() string {
	if len(f.IdentifiedBy) > 0 {
		return f.IdentifiedBy[0]
	}

	return "code"
}

// primarySettingsOf are the settings of a primary factor of the
// application's own, or false for any other factor.
func (c Config) primarySettingsOf(factor string) (primarySettings, bool) {
	for _, settings := range c.primaryFactors {
		if settings.key == factor {
			return settings, true
		}
	}

	return primarySettings{}, false
}

// primaryKeys are the keys of the application's own primary factors.
func (c Config) primaryKeys() []string {
	var keys []string
	for _, settings := range c.primaryFactors {
		keys = append(keys, settings.key)
	}

	return keys
}

// primaryRegistry is every primary factor's key registered in the process,
// as the Rust crate classifies them for the process: what startsSignIn and
// answersChallenges read, which see only a factor's key.
var primaryRegistry sync.Map

// isPrimaryKey reports whether a primary factor of an application's own has
// the key in this process.
func isPrimaryKey(factor string) bool {
	_, ok := primaryRegistry.Load(factor)

	return ok
}

// codeRegistry is every code factor's key registered in the process, so a
// key can't be a primary factor's in one application and a code factor's
// in another: isPrimaryKey would answer for both.
var codeRegistry sync.Map

// checkProcessKeys refuses a primary, code, or WebAuthn key factor whose key
// is registered as a different kind in another application in this process.
func checkProcessKeys[U any](codes []CodeFactor[U], primaries []PrimaryFactor[U], keys []KeyFactor) error {
	var problems []error
	for _, factor := range primaries {
		if _, taken := codeRegistry.Load(factor.Key); taken {
			problems = append(problems, fmt.Errorf("keyring: the primary factor %q has the key of a code factor registered in this process: a primary factor's key is the process's, so give each its own", factor.Key))
		}
		if isCustomKeyFactor(factor.Key) {
			problems = append(problems, fmt.Errorf("keyring: the primary factor %q has the key of a WebAuthn key factor registered in this process: give each its own", factor.Key))
		}
	}
	for _, factor := range codes {
		if isPrimaryKey(factor.Key) {
			problems = append(problems, fmt.Errorf("keyring: the code factor %q has the key of a primary factor registered in this process: a primary factor's key is the process's, so give each its own", factor.Key))
		}
		if isCustomKeyFactor(factor.Key) {
			problems = append(problems, fmt.Errorf("keyring: the code factor %q has the key of a WebAuthn key factor registered in this process: give each its own", factor.Key))
		}
	}
	for _, factor := range keys {
		if isPrimaryKey(factor.Key) {
			problems = append(problems, fmt.Errorf("keyring: the WebAuthn key factor %q has the key of a primary factor registered in this process: give each its own", factor.Key))
		}
		if _, taken := codeRegistry.Load(factor.Key); taken {
			problems = append(problems, fmt.Errorf("keyring: the WebAuthn key factor %q has the key of a code factor registered in this process: give each its own", factor.Key))
		}
	}

	return errors.Join(problems...)
}

// knownCategories are the categories a factor can prove.
var knownCategories = []string{knowledge, possession, inherence}

// checkPrimaryFactors refuses the application's primary factors where one
// can't work: a key a route can't name, or that's one of Keyring's own or
// a code factor's, a key given twice, nothing to identify users with, no
// default name, or nothing proved.
func checkPrimaryFactors[U any](cfg Config, factors []PrimaryFactor[U]) error {
	var problems []string
	seen := map[string]bool{}
	for _, factor := range factors {
		key := factor.Key
		valid := key != "" && strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
		_, isCode := cfg.codeSettingsOf(key)
		isKey := cfg.isWebAuthnFactor(key)
		switch {
		case !valid:
			problems = append(problems, fmt.Sprintf("a primary factor's key is lowercase letters, digits and dashes, as a route names it, which %q isn't", key))
		case slices.Contains(ownKeys, key) || isCode || isKey:
			problems = append(problems, fmt.Sprintf("the primary factor %q has the key of one of Keyring's own factors or routes, or of another factor: give it a key of its own", key))
		case seen[key]:
			problems = append(problems, fmt.Sprintf("the primary factor %q was given to Keyring twice", key))
		}
		seen[key] = true
		if factor.Identifies == nil {
			problems = append(problems, fmt.Sprintf("the primary factor %q has nothing to identify users with: give it Identifies", key))
		}
		if strings.TrimSpace(factor.DefaultName) == "" {
			problems = append(problems, fmt.Sprintf("the primary factor %q has no DefaultName", key))
		}
		if len(factor.Categories) == 0 {
			problems = append(problems, fmt.Sprintf("the primary factor %q proves no category: give it at least one, such as keyring.Possession", key))
		}
		for _, category := range factor.Categories {
			if !slices.Contains(knownCategories, category) {
				problems = append(problems, fmt.Sprintf("the primary factor %q proves %q, which isn't keyring.Knowledge, keyring.Possession or keyring.Inherence", key, category))
			}
		}
	}

	if len(problems) == 0 {
		return nil
	}
	slices.Sort(problems)

	return errors.New("keyring: " + strings.Join(problems, "; "))
}

// primaryFactor is the application's primary factor with the key, or nil.
func (k *Keyring[U]) primaryFactor(key string) *PrimaryFactor[U] {
	for i := range k.primaryFactors {
		if k.primaryFactors[i].Key == key {
			return &k.primaryFactors[i]
		}
	}

	return nil
}

// loginWithFactor answers POST /login/{factor}: a sign in with any primary
// factor that can start one, as the PHP package's
// AuthenticatedSessionController::store(). A 404 for anything else, a
// second factor, security keys and a factor this application doesn't have
// among them.
func (k *Keyring[U]) loginWithFactor(r *web.Request) *web.Response {
	return answerOf(k.signInWith(r, r.PathValue("factor")))
}

// signInWith signs in with the primary factor key, as the PHP package's
// Keyring::attempt() takes any: the password and passkeys as their own
// routes sign in, single sign-on with no identity as an account nobody
// linked, and a first factor of the application's own. A 404 for any
// other factor.
func (k *Keyring[U]) signInWith(r *web.Request, key string) (*web.Response, error) {
	switch {
	case key == "password" && k.config.Factors.Password:
		return k.signInWithPassword(r)
	case key == "passkey" && k.config.Factors.Passkeys:
		return k.signInWithPasskey(r)
	case key == "sso" && k.config.Factors.SingleSignOn:
		return k.signInWithNoIdentity(r)
	}
	if factor := k.primaryFactor(key); factor != nil {
		return k.signInWithFactor(r, factor)
	}

	return nil, &web.Error{Status: http.StatusNotFound}
}

// signInWithNoIdentity is single sign-on at POST /login/sso, which no
// provider sent back: its identity only comes with a callback, so it names
// nobody and is refused as an account nobody linked is, under the
// address's limit, as the PHP package's SingleSignOn::identify() finds
// nobody without one.
func (k *Keyring[U]) signInWithNoIdentity(r *web.Request) (*web.Response, error) {
	const factor = "sso"

	startingSignIn(r)
	box := k.startTimebox(r)
	defer box.wait()

	if err := event.Dispatch(r, Attempting{Factor: factor, Purpose: purposeLogin}); err != nil {
		return nil, err
	}

	check := func() (bool, error) { return false, nil }
	onFailed := func(refused bool, retryAfter *int64) error {
		if refused {
			return event.Dispatch(r, Lockout{Factor: factor, RetryAfter: retryAfter})
		}

		return event.Dispatch(r, FactorFailed[U]{Factor: factor, Purpose: purposeLogin, Identifying: true})
	}
	throttled, err := throttle(r, ipLimits(factor, clientIP(r), k.config.Limits), k.config.Limits, check, onFailed)
	if err != nil {
		return nil, err
	}

	refusal := signInRefusal{}
	if throttled.result == lockedOut {
		if !throttled.announced {
			if err := event.Dispatch(r, Lockout{Factor: factor, RetryAfter: throttled.retryAfter}); err != nil {
				return nil, err
			}
		}
		refusal = signInRefusal{throttled: true, retryAfter: throttled.retryAfter}
	}

	return nil, k.refusedOn(r, factor, k.config.Username, refusal, ReasonInvalidCredentials, authFailed)
}

// signInWithFactor signs in with a first factor of the application's own,
// as the PHP package's pipeline runs one: the fields checked, then under
// its limits the factor finds the user and checks their proof, and the
// steps after the proof, risk and the policy run as after a password.
// Signed in, or on to the challenge, as the answer; a refusal as the
// error, on the factor's first identifying field.
func (k *Keyring[U]) signInWithFactor(r *web.Request, factor *PrimaryFactor[U]) (*web.Response, error) {
	// A sign in that was half done in this browser is over, as the PHP
	// package's attempt() forgets it before it starts another.
	startingSignIn(r)

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return nil, err
	}

	// Before the limits, as the PHP package's VerifyFactor validates
	// before it looks at a quiet refusal: a missing field is answered the
	// same whether or not the account is refused. A test that decides the
	// factor skips it, as the PHP package's fake skips the rules.
	if validates, ok := factor.Identifies.(ValidatesSignIns); ok && !k.decided(r, factor.Key) {
		if err := validates.Validate(r, input); err != nil {
			return nil, err
		}
	}
	asked := ticked{remember: boolean(input["remember"]), trust: boolean(input["trust"])}

	box := k.startTimebox(r)
	result, err := k.attemptPrimary(r, factor, input, asked)
	if err != nil {
		box.wait()

		return nil, err
	}

	if result.refused != nil {
		box.wait()

		return nil, k.refusedOn(r, factor.Key, factor.field(), *result.refused, ReasonInvalidCredentials, authFailed)
	}

	return k.finishSignIn(r, result, asked)
}

// stall spends the time the factor's proof would have.
func (f PrimaryFactor[U]) stall(ctx context.Context) {
	if stalls, ok := f.Identifies.(Stalls); ok {
		stalls.Stall(ctx)
	}
}

// attemptPrimary runs a sign in with a first factor of the application's
// own up to signing in. A factor that names its user by the username
// counts under the name and its account, as the password does; any other
// names its own user, so only the address's limit counts before the proof.
func (k *Keyring[U]) attemptPrimary(r *web.Request, factor *PrimaryFactor[U], input map[string]any, asked ticked) (signInResult[U], error) {
	key := factor.Key

	if err := event.Dispatch(r, Attempting{Factor: key, Purpose: purposeLogin}); err != nil {
		return signInResult[U]{}, err
	}

	typed := ""
	if slices.Contains(factor.IdentifiedBy, k.config.Username) {
		typed = normalizeUsername(stringField(input, k.config.Username))
	}
	limits := ipLimits(key, clientIP(r), k.config.Limits)
	if typed != "" {
		found, err := k.users.FindForLogin(r, typed)
		if err != nil {
			return signInResult[U]{}, err
		}
		var owner *account
		if found != nil {
			found := accountOf(k.config, found)
			owner = &found
		}
		known, err := k.knownBrowser(r, owner)
		if err != nil {
			return signInResult[U]{}, err
		}
		// Looked for whoever has the name, so it costs what a real one
		// does.
		markOf := "name:" + typed
		if owner != nil {
			markOf = owner.key()
		}
		cleared, err := clearedMark(r, markOf)
		if err != nil {
			return signInResult[U]{}, err
		}
		limits = factorLimits(k.config.Limits, k.config.Features.Devices, key, typed, clientIP(r), owner, known, cleared)
	}

	// Who the factor found, once they may be signed in here, for a failure
	// to name them; whether the factor was asked at all, as a quiet
	// refusal never asks it; and whether a step refused a right answer.
	var identified *U
	var shown *authenticator
	factorAsked := false
	stepRefused := false
	var result signInResult[U]
	check := func() (bool, error) {
		factorAsked = true

		user, found, err := k.identifyPrimary(r, factor, input)
		if err != nil || user == nil {
			return false, err
		}
		identified, shown = user, found

		answer, err := k.primaryAuthenticatorOf(r, *found)
		if err != nil {
			return false, err
		}
		// A test may decide the proof itself (keyringtest.Fake).
		right, decided := k.decision(r, key)
		if !decided {
			if right, err = factor.Identifies.Verify(r, user, answer, input); err != nil {
				return false, err
			}
		}
		k.noteCheck(r, key, right)
		if !right {
			return false, nil
		}
		if !found.virtual {
			if err := markUsed(r, found.ID); err != nil {
				return false, err
			}
		}

		proof := found.wouldProve(unixNow(r))
		proof.PhishingResistant, proof.DeviceBound = factor.PhishingResistant, factor.DeviceBound
		if err := event.Dispatch(r, FactorVerified[U]{User: user, Factor: key}); err != nil {
			return false, err
		}

		owner := accountOf(k.config, user)
		authenticators, err := loadAuthenticators(r, k.config, owner, k.hasPassword(r, user))
		if err != nil {
			return false, err
		}

		// The pipeline's steps, as after a password: one Keyring can't
		// check would be skipped, so the sign in is refused instead.
		proved := []verification{proof}
		steps := &StepContext[U]{
			User: user, Factor: key, Identifying: true,
			Attempt:  Attempt{Purpose: purposeLogin, Remember: asked.remember, Verifications: []Verification{verificationOf(proof)}},
			errorKey: factor.field(), owner: owner,
		}
		required, err := k.runSteps(r, steps, authenticators, nil)
		if err != nil || required == nil {
			stepRefused = err == nil

			return false, err
		}

		if required.isMetBy(proved) {
			result.user, result.proved = user, proved
		} else {
			pending := startAttempt(r, k.config, user, proved, *required, asked)
			steps.Attempt.noteOn(&pending)
			result.pending = &pending
		}

		return true, nil
	}
	onFailed := func(refused bool, retryAfter *int64) error {
		if refused {
			return event.Dispatch(r, Lockout{Factor: key, RetryAfter: retryAfter})
		}
		if stepRefused {
			return nil
		}

		failure := FactorFailed[U]{User: identified, Factor: key, Username: typed, Purpose: purposeLogin, Identifying: typed == ""}
		if shown != nil && !shown.virtual {
			failure.AuthenticatorID = shown.ID
		}

		return event.Dispatch(r, failure)
	}

	throttled, err := throttle(r, limits, k.config.Limits, check, onFailed)

	// Said once the failure is counted, whatever a FactorFailed listener
	// did, as after a password.
	if throttled.accountLocked && identified != nil {
		err = errors.Join(err, event.Dispatch(r, AccountLocked[U]{User: identified, Factor: key}))
	}
	if err != nil {
		return signInResult[U]{}, err
	}

	switch throttled.result {
	case failed:
		// Refused without saying so, before the factor was asked: it
		// costs what checking a proof would have.
		if !factorAsked {
			factor.stall(r)
		}

		return signInResult[U]{refused: &signInRefusal{}}, nil
	case lockedOut:
		if !throttled.announced {
			if err := event.Dispatch(r, Lockout{Factor: key, RetryAfter: throttled.retryAfter}); err != nil {
				return signInResult[U]{}, err
			}
		}

		return signInResult[U]{refused: &signInRefusal{throttled: true, retryAfter: throttled.retryAfter}}, nil
	}

	return result, nil
}

// identifyPrimary is who the factor found, as the PHP package's
// VerifyFactor::identify() takes it, with the authenticator the request is
// aimed at: someone the application doesn't let sign in here, or a row
// that isn't one of theirs of this factor, is nobody, after the time
// checking their proof would have taken.
func (k *Keyring[U]) identifyPrimary(r *web.Request, factor *PrimaryFactor[U], input map[string]any) (*U, *authenticator, error) {
	identified, err := factor.Identifies.Identify(r, input)
	if err != nil || identified == nil || identified.User == nil {
		return nil, nil, err
	}
	user := identified.User

	if !k.allowsSignIn(r, user) {
		factor.stall(r)

		return nil, nil, nil
	}

	if identified.AuthenticatorID == "" {
		proves := slices.Clone(factor.Categories)

		return user, &authenticator{ID: factor.Key, Factor: factor.Key, Name: factor.DefaultName, virtual: true, proves: proves}, nil
	}

	// One of the user's own rows of the factor, as their keyring has it:
	// anything else names nobody.
	held, err := loadAuthenticators(r, k.config, accountOf(k.config, user), k.hasPassword(r, user))
	if err != nil {
		return nil, nil, err
	}
	for _, a := range held {
		if !a.virtual && a.ID == identified.AuthenticatorID && a.Factor == factor.Key {
			return user, &a, nil
		}
	}
	factor.stall(r)

	return nil, nil, nil
}

// primaryAuthenticatorOf is the authenticator as Verify gets it, its secret
// decrypted.
func (k *Keyring[U]) primaryAuthenticatorOf(ctx context.Context, a authenticator) (PrimaryAuthenticator, error) {
	shown := PrimaryAuthenticator{Name: a.Name}
	if a.virtual {
		return shown, nil
	}
	shown.ID, shown.Meta, shown.CredentialID = a.ID, a.Meta, a.CredentialID

	secret, err := db.Table("keyring_authenticators").Where("id", "=", a.ID).Value[*string](ctx, "secret")
	if err != nil || secret == nil {
		return shown, err
	}
	decrypted, err := crypt.DecryptString(ctx, *secret)
	if err != nil {
		return shown, err
	}
	shown.Secret = &decrypted

	return shown, nil
}

// showFactorOptions answers GET /login/{key}/options for a factor of the
// application's own that names its own user, as the PHP package's
// AuthenticatedSessionController::options(): what the browser needs to
// start, under "options", or a 404 when it has nothing to give.
func (k *Keyring[U]) showFactorOptions(discovers DiscoversUsers) web.Handler {
	return func(r *web.Request) *web.Response {
		options, err := discovers.LoginOptions(r)
		if err != nil {
			return web.Fail(err)
		}
		if options == nil {
			return web.Abort(http.StatusNotFound)
		}

		return web.JSON(map[string]any{"options": options})
	}
}
