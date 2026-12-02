package keyring

import "go.laravel.com/web"

// What the session has proved, as the PHP package's SessionAssurance keeps
// it in the session: each verification under its authenticator (or its
// factor, for one with no row), when the session was last active, and the
// level it signed in at. The level a session is at, and how long each level
// keeps counting, come with step 4 of the port; a sign in only resets it.

const (
	// verifiedKey holds the verifications, the PHP package's
	// SessionAssurance::KEY.
	verifiedKey = "keyring.verified"
	// activeKey holds when the session was last active, in Unix seconds.
	activeKey = "keyring.active_at"
	// lapsedKey holds when inactivity last lapsed each level.
	lapsedKey = "keyring.lapsed_at"
	// signedInLevelKey holds the level the session signed in at.
	signedInLevelKey = "keyring.signed_in_level"
	// pendingConfirmKey is where a confirm in progress is kept.
	pendingConfirmKey = "keyring.attempt.confirm"
	// passwordConfirmedKey is Laravel's own note of a confirmed password.
	passwordConfirmedKey = "auth.password_confirmed_at"
)

// resetAssurance replaces what the session has proved, for a brand new
// sign in, as SessionAssurance::reset() does.
func resetAssurance(r *web.Request, verifications []verification) {
	session := r.Session()
	session.Forget(verifiedKey, lapsedKey, signedInLevelKey, pendingConfirmKey, passwordConfirmedKey)

	stored := map[string]verification{}
	for _, v := range verifications {
		key := v.Factor
		if v.Authenticator != nil {
			key = *v.Authenticator
		}
		stored[key] = v
	}
	session.Put(verifiedKey, stored)
	session.Put(activeKey, unixNow(r))
	session.Put(signedInLevelKey, assuranceOf(verifications))
}
