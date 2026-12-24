package keyring

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"

	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// Attempts, as the PHP package's Attempt and AttemptStore keep them in the
// session: a sign in that proved its password and waits for a second
// factor (a pending login, under keyring.attempt.login), or a confirm
// (step-up) in progress (under keyring.attempt.confirm), each with the
// requirement it has to meet. Each purpose has a key of its own, so what
// one keeps can never answer the other. It's stored as JSON encrypted with
// the application key, even where the session already is, so a session
// store that leaks doesn't give away what a sign in has proved. The
// challenge pages (challenge.go) carry an attempt on.

// The purposes an attempt can have, as the PHP package's Purpose.
const (
	purposeLogin   = "login"
	purposeConfirm = "confirm"
)

// pendingLoginKey is the session key a pending login is kept under, the
// PHP package's AttemptStore::key(Purpose::Login).
const pendingLoginKey = "keyring.attempt.login"

// attemptKey is the session key an attempt for purpose is kept under.
func attemptKey(purpose string) string {
	if purpose == purposeConfirm {
		return pendingConfirmKey
	}

	return pendingLoginKey
}

// attempt is a sign in or a confirm in progress, as the PHP package's
// Attempt::toArray() keeps it, with the credentials AttemptStore adds.
type attempt struct {
	// ID is 40 random characters, which every copy of the session that
	// holds it shares.
	ID      string `json:"id"`
	Purpose string `json:"purpose"`
	Guard   string `json:"guard"`
	UserID  int64  `json:"user_id"`
	// ExpiresAt is when it ends, in Unix seconds.
	ExpiresAt int64 `json:"expires_at"`
	// Remember is whether the user ticked "remember me" with the first
	// factor.
	Remember      bool           `json:"remember"`
	Verifications []verification `json:"verifications"`
	Requirement   *requirement   `json:"requirement"`
	// State is what a factor keeps between showing its challenge and
	// checking the answer, by factor.
	State map[string]any `json:"state"`
	// Presented is which authenticator the challenge page last showed, by
	// factor.
	Presented map[string]string `json:"presented"`
	Device    attemptDevice     `json:"device"`
	// Risk is what the risk signals found, once they've run (an empty
	// list for nothing), as the PHP package's Risk::toArray() keeps it,
	// or nil before.
	Risk      *[]Finding `json:"risk"`
	StepUp    bool       `json:"step_up"`
	Exhausted bool       `json:"exhausted"`
	// Carried is how many of the verifications it started with: what a
	// confirm built on. The rest were proved during the attempt.
	Carried int `json:"carried"`
	// Confirms is what a confirm that it's the owner is for, which only
	// what the account counts on can answer. Empty for a sign in and for a
	// plain step-up to a level.
	Confirms confirmsKind `json:"confirms,omitempty"`
	// Credentials stand in for the user's password hash and address, so a
	// password or address changed since ends the sign in.
	Credentials string `json:"credentials"`
	// suspected is a passkey that answered with a count that didn't go up,
	// for the failure to say so (CloneSuspected). Never kept.
	suspected *authenticator
}

// attemptDevice is the browser's device as the steps after the first
// factor found it (StepResolveDevice): which device it is (ID, Resolved),
// for the policy and the risk signals.
type attemptDevice struct {
	ID       *string `json:"id"`
	Resolved bool    `json:"resolved"`
	// Trust is whether the user asked, with a right answer at any step, not
	// to be asked again on this device, as the PHP package's ResolveDevice
	// notes it. Whether the sign in earned it is asked as it completes.
	Trust bool `json:"trust"`
}

// startAttempt is a pending login by user, with what it has proved so far,
// to meet required, and what was ticked with the password.
func startAttempt[U auth.Authenticatable](r *web.Request, cfg Config, user *U, proved []verification, required requirement, asked ticked) attempt {
	started := newAttempt(r, cfg, purposeLogin, user, proved, required)
	started.Remember = asked.remember
	started.Device.Trust = asked.trust
	// A sign in started with its password, which it didn't carry from
	// anywhere.
	started.Carried = 0

	return started
}

// newAttempt is an attempt for purpose by user, which has to meet required,
// starting with what's been proved already, as the PHP package's
// Attempt::start(): for a confirm, what still counts toward the level it
// raises, which it builds on.
func newAttempt[U auth.Authenticatable](r *web.Request, cfg Config, purpose string, user *U, proved []verification, required requirement) attempt {
	if proved == nil {
		proved = []verification{}
	}

	return attempt{
		ID:            str.Random(40),
		Purpose:       purpose,
		Guard:         cfg.Guard,
		UserID:        idOf(user),
		ExpiresAt:     unixNow(r) + seconds(cfg.PendingLogins),
		Verifications: proved,
		Requirement:   &required,
		State:         map[string]any{},
		Presented:     map[string]string{},
		Carried:       len(proved),
		Credentials:   credentialsOf(user),
	}
}

// credentialsOf stands in for the user's password hash and address, as the
// PHP package's AttemptStore::credentials() takes them: SHA-256 of the two.
func credentialsOf[U auth.Authenticatable](user *U) string {
	sum := sha256.Sum256([]byte(passwordOf(user) + "|" + normalizeUsername(emailOf(user))))

	return hex.EncodeToString(sum[:])
}

// complete reports whether what it has proved meets its requirement, and
// for a confirm that it's the owner, shows that, as the PHP package's
// Attempt::$complete.
func (a attempt) complete(u userKeyring) bool {
	if a.Requirement == nil {
		return false
	}
	if a.Confirms != confirmsNone {
		return confirming{u}.isMet(*a.Requirement, a.Verifications, a.Confirms)
	}

	return a.Requirement.isMetBy(a.Verifications)
}

// options returns the authenticators the challenge or confirm page can
// offer next, as the PHP package's Attempt::options().
func (a attempt) options(u userKeyring) []authenticator {
	if a.Requirement == nil {
		return nil
	}
	if a.Confirms != confirmsNone {
		return confirming{u}.options(*a.Requirement, a.Verifications, a.Confirms)
	}

	return u.usefulFor(*a.Requirement, a.Verifications, a.Purpose)
}

// added is what it proved itself, without what it started with.
func (a attempt) added() []verification {
	if a.Carried >= len(a.Verifications) {
		return nil
	}

	return a.Verifications[max(a.Carried, 0):]
}

// record notes a factor proved, and forgets what was kept and shown for
// it.
func (a *attempt) record(v verification) {
	delete(a.State, v.Factor)
	delete(a.Presented, v.Factor)
	a.Verifications = append(a.Verifications, v)
}

// present remembers which authenticator the page showed for its factor.
func (a *attempt) present(shown authenticator) {
	if a.Presented == nil {
		a.Presented = map[string]string{}
	}
	a.Presented[shown.Factor] = shown.ID
}

// firstVerification is the first step of a sign in, when it has passed:
// the first thing it proved that the user knows, such as the password, as
// the PHP package's FactorFailed::firstFactor() finds it. Nil for a sign
// in that hasn't, and for a confirm.
func (a attempt) firstVerification() *verification {
	if a.Purpose != purposeLogin {
		return nil
	}
	for i := range a.Verifications {
		if slices.Contains(a.Verifications[i].Categories, knowledge) {
			return &a.Verifications[i]
		}
	}

	return nil
}

// firstFactor is the factor of the first step of a sign in, when it has
// passed, or "" for a sign in that hasn't and for a confirm.
func (a attempt) firstFactor() string {
	if first := a.firstVerification(); first != nil {
		return first.Factor
	}

	return ""
}

// factors is the factors it proved, in the order it proved them.
func (a attempt) factors() []string {
	factors := []string{}
	for _, v := range a.Verifications {
		factors = append(factors, v.Factor)
	}

	return factors
}

// saveAttempt keeps the attempt in the session under its purpose's key,
// encrypted, as the PHP package's EncryptedSession puts it, in place of
// any there was.
func saveAttempt(r *web.Request, kept attempt) error {
	encoded, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	encrypted, err := crypt.EncryptString(r, string(encoded))
	if err != nil {
		return err
	}
	r.Session().Put(attemptKey(kept.Purpose), encrypted)

	return nil
}

// savePendingLogin keeps a pending login in the session.
func savePendingLogin(r *web.Request, pending attempt) error {
	return saveAttempt(r, pending)
}

// forgetAttempt ends the attempt for purpose that was half done in this
// browser.
func forgetAttempt(r *web.Request, purpose string) {
	r.Session().Forget(attemptKey(purpose))
}

// forgetPendingLogin ends a sign in that was half done in this browser.
func forgetPendingLogin(r *web.Request) {
	forgetAttempt(r, purposeLogin)
}

// currentAttempt is the attempt for purpose in the session, with its user,
// unless it can't be read back (the key changed, or it isn't Keyring's),
// it's for another purpose, it expired, it started under another guard,
// its user is gone, their password or address changed since, an
// authenticator it proved is no longer on the account, or the user may no
// longer be signed in (allowsSignIn), as the PHP package's
// AttemptStore::stillStands(). A confirm also has to be the
// signed-in user's: signedIn is their ID. One that doesn't stand is
// forgotten, and nil is returned, as for one that expired.
func (k *Keyring[U]) currentAttempt(r *web.Request, purpose string, signedIn int64) (*attempt, *U, error) {
	found, user, err := k.storedAttempt(r, purpose, signedIn)
	if err != nil {
		return nil, nil, err
	}
	if found == nil {
		forgetAttempt(r, purpose)
	}

	return found, user, nil
}

func (k *Keyring[U]) storedAttempt(r *web.Request, purpose string, signedIn int64) (*attempt, *U, error) {
	payload, ok := r.Session().Value[string](attemptKey(purpose))
	if !ok {
		return nil, nil, nil
	}
	decrypted, err := crypt.DecryptString(r, payload)
	if err != nil {
		return nil, nil, nil
	}
	var kept attempt
	if json.Unmarshal([]byte(decrypted), &kept) != nil || kept.Purpose != purpose || kept.Requirement == nil || !kept.Confirms.known() {
		return nil, nil, nil
	}
	if purpose == purposeConfirm && kept.UserID != signedIn {
		return nil, nil, nil
	}
	if kept.ExpiresAt < unixNow(r) || kept.Guard != k.config.Guard {
		return nil, nil, nil
	}

	user, err := k.users.Find(r, strconv.FormatInt(kept.UserID, 10))
	if err != nil || user == nil {
		return nil, nil, err
	}
	// Compared in constant time: it's a hash, but of the password's hash.
	if subtle.ConstantTimeCompare([]byte(kept.Credentials), []byte(credentialsOf(user))) != 1 {
		return nil, nil, nil
	}
	if keeps, err := keepsItsAuthenticators(r, accountOf(k.config, user), kept.Verifications); err != nil || !keeps {
		return nil, nil, err
	}
	if !k.allowsSignIn(r, user) {
		return nil, nil, nil
	}

	return &kept, user, nil
}
