package keyring

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"go.laravel.com/crypt"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// A pending login, as the PHP package's Attempt and AttemptStore keep one:
// a sign in that proved its password and waits for a second factor, in the
// session under keyring.attempt.login, with the requirement it has to meet.
// It's stored as JSON encrypted with the application key, even where the
// session already is, so a session store that leaks doesn't give away what
// a sign in has proved. The challenge page that carries it on is step 5 of
// the port; until then a pending login is only ever started.

// pendingLoginKey is the session key a pending login is kept under, the
// PHP package's AttemptStore::key(Purpose::Login).
const pendingLoginKey = "keyring.attempt.login"

// attempt is a sign in in progress, as the PHP package's Attempt::toArray()
// keeps it, with the credentials AttemptStore adds.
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
	// Risk is what the risk signals found, once they've run.
	Risk      any  `json:"risk"`
	StepUp    bool `json:"step_up"`
	Exhausted bool `json:"exhausted"`
	// Carried is how many of the verifications it started with.
	Carried int `json:"carried"`
	// Credentials stand in for the user's password hash and address, so a
	// password or address changed since ends the sign in.
	Credentials string `json:"credentials"`
}

// attemptDevice is the browser's device as the steps after the first
// factor found it.
type attemptDevice struct {
	ID       *string `json:"id"`
	Resolved bool    `json:"resolved"`
	Trust    bool    `json:"trust"`
}

// startAttempt is a pending login by user, with what it has proved so far,
// to meet required.
func startAttempt[U any](r *web.Request, cfg Config, user *U, proved []verification, required requirement, remember bool) attempt {
	return attempt{
		ID:            str.Random(40),
		Purpose:       "login",
		Guard:         cfg.Guard,
		UserID:        idOf(user),
		ExpiresAt:     unixNow(r) + seconds(cfg.PendingLogins),
		Remember:      remember,
		Verifications: proved,
		Requirement:   &required,
		State:         map[string]any{},
		Presented:     map[string]string{},
		Credentials:   credentialsOf(user),
	}
}

// credentialsOf stands in for the user's password hash and address, as the
// PHP package's AttemptStore::credentials() takes them: SHA-256 of the two.
func credentialsOf[U any](user *U) string {
	sum := sha256.Sum256([]byte(passwordOf(user) + "|" + normalizeUsername(emailOf(user))))

	return hex.EncodeToString(sum[:])
}

// savePendingLogin keeps the attempt in the session, encrypted, as the PHP
// package's EncryptedSession puts it.
func savePendingLogin(r *web.Request, pending attempt) error {
	encoded, err := json.Marshal(pending)
	if err != nil {
		return err
	}
	encrypted, err := crypt.EncryptString(r, string(encoded))
	if err != nil {
		return err
	}
	r.Session().Put(pendingLoginKey, encrypted)

	return nil
}

// forgetPendingLogin ends a sign in that was half done in this browser.
func forgetPendingLogin(r *web.Request) {
	r.Session().Forget(pendingLoginKey)
}
