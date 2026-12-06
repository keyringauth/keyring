package keyring

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.laravel.com/crypt"
	"go.laravel.com/event"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/web"
)

// Signing in with a code emailed to the address typed, while emailed codes
// sign in ([EmailCodesAsSignIn]), as the PHP package's
// EmailSignInController: POST /login/email-code/send asks for a code and
// POST /login/email-code types it, both for guests, under the session
// lock. Asking answers the same, in the same time, whether or not the
// address has an account, and only an account that may sign in by email is
// sent anything. The browser keeps the sign in it asked for in its session,
// encrypted, and the code is kept on the server, as a sign in's codes are
// (codes.go), under the sign in's ID, so the sign-in link (sign_in_links.go)
// works for it unchanged. A right code goes on through the pipeline as any
// first factor does: the policy may still ask for a second factor.

// emailSignInKey is the session key a pending email sign in is kept under,
// as the PHP package's keyring.email_sign_in.
const emailSignInKey = "keyring.email_sign_in"

// emailSignIn is a sign in by email the browser asked a code for, as the
// PHP package keeps it in the session.
type emailSignIn struct {
	// ID is 40 random characters: the code and its guesses are kept under
	// it, so asking again for the same address keeps it, and the guesses
	// carry on.
	ID string `json:"id"`
	// User is the account the address found, its ID as JSON, or null for
	// none, padded to emailSignInUserWidth, so the sign in is the same
	// length with an account or without: a session the browser holds
	// itself (the cookie driver) says nothing about which.
	User  string `json:"user"`
	Guard string `json:"guard"`
	// Address is the address typed, normalised as a username is.
	Address string `json:"address"`
	// Credentials stand in for the user's password hash and address, as a
	// pending sign in's do, so a change to either ends it. For an address
	// with no account, random ones no account has, of the same length.
	Credentials string `json:"credentials"`
	// CodeExpiresAt is when the code works until, decoy or real, in Unix
	// seconds, for the login page to say.
	CodeExpiresAt *int64 `json:"code_expires_at"`
	// ExpiresAt is when the sign in ends, in Unix seconds.
	ExpiresAt int64 `json:"expires_at"`
}

// emailSignInUserWidth is how wide the user's ID is kept, as padded JSON,
// as the PHP package's EmailSignIns::USER_WIDTH: wider than any ID a users
// table holds.
const emailSignInUserWidth = 64

// emailSignInUser is the user's ID as an email sign in keeps it: JSON,
// padded with spaces, null for none.
func emailSignInUser(id *int64) string {
	encoded := "null"
	if id != nil {
		encoded = strconv.FormatInt(*id, 10)
	}

	return fmt.Sprintf("%-*s", emailSignInUserWidth, encoded)
}

// userID is the ID of the account the sign in is for, or false for none.
func (s emailSignIn) userID() (int64, bool) {
	var id *int64
	if json.Unmarshal([]byte(strings.TrimSpace(s.User)), &id) != nil || id == nil {
		return 0, false
	}

	return *id, true
}

// pendingEmailSignIn is the email sign in this browser asked a code for,
// unless it can't be read back, ended, or started under another guard.
func (k *Keyring[U]) pendingEmailSignIn(r *web.Request) *emailSignIn {
	if !r.HasSession() {
		return nil
	}
	payload, ok := r.Session().Value[string](emailSignInKey)
	if !ok {
		return nil
	}
	decrypted, err := crypt.DecryptString(r, payload)
	if err != nil {
		return nil
	}
	var kept emailSignIn
	if json.Unmarshal([]byte(decrypted), &kept) != nil || kept.ID == "" || kept.User == "" || kept.Credentials == "" || kept.Guard != k.config.Guard || kept.ExpiresAt < unixNow(r) {
		return nil
	}

	return &kept
}

// saveEmailSignIn keeps the email sign in in the session, encrypted, as an
// attempt is kept.
func saveEmailSignIn(r *web.Request, kept emailSignIn) error {
	encoded, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	encrypted, err := crypt.EncryptString(r, string(encoded))
	if err != nil {
		return err
	}
	r.Session().Put(emailSignInKey, encrypted)

	return nil
}

// forgetEmailSignIn ends the email sign in this browser asked for.
func forgetEmailSignIn(r *web.Request) {
	r.Session().Forget(emailSignInKey)
}

// startingSignIn forgets what this browser had half done before another
// sign in starts, as the PHP package's Keyring::attempt(): a pending sign
// in, and an email sign in it asked a code for.
func startingSignIn(r *web.Request) {
	forgetPendingLogin(r)
	if r.HasSession() {
		forgetEmailSignIn(r)
	}
}

// emailSignInProps is the login page's emailSignIn: nil unless emailed
// codes sign in, and otherwise how many digits a code has, whether this
// browser asked for one (for any address), and until when it works.
func (k *Keyring[U]) emailSignInProps(r *web.Request) (any, error) {
	if !k.config.emailSignsIn() {
		return nil, nil
	}
	settings, _ := k.config.codeSettingsOf("email-code")

	pending := k.pendingEmailSignIn(r)
	var expires any
	if pending != nil && pending.CodeExpiresAt != nil {
		expires = iso8601(*pending.CodeExpiresAt)
	}

	return ordered{{"length", settings.length}, {"sent", pending != nil}, {"expiresAt", expires}}, nil
}

// sendEmailSignInCode answers POST /login/email-code/send, as the PHP
// package's EmailSignInController::send(): the address is required, then
// inside the timebox, the same for every address, its account is looked
// for, the address's sending limit counted, and the sign in kept in the
// session. Only an account that may sign in by email is sent a code, after
// the answer, so how long it takes doesn't show. Every address gets the
// same answer: code-sent, which a page visit takes back to the login page.
func (k *Keyring[U]) sendEmailSignInCode(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	typed, invalid := k.typedAddress(input)
	if invalid != nil {
		return web.Fail(invalid)
	}

	box := k.startTimebox(r)
	defer box.wait()

	address := normalizeUsername(typed)
	found, err := k.users.FindForLogin(r, address)
	if err != nil {
		return web.Fail(err)
	}
	// Only someone who may sign in by email is sent a code, or counted as
	// an account.
	if found != nil {
		allowed, err := k.allowsSignInBy(r, found, true)
		if err != nil {
			return web.Fail(err)
		}
		if !allowed {
			found = nil
		}
	}
	quiet, err := k.sendingTo(r, address, found)
	if err != nil {
		return web.Fail(err)
	}
	// The account has had all the codes it gets, however its address was
	// typed: nothing more is sent, as for an address with no account.
	if quiet {
		found = nil
	}

	settings, _ := k.config.codeSettingsOf("email-code")
	now := unixNow(r)
	codeExpires := now + seconds(settings.ttl)
	started := emailSignIn{
		ID:            str.Random(40),
		User:          emailSignInUser(nil),
		Guard:         k.config.Guard,
		Address:       address,
		Credentials:   randomCredentials(),
		CodeExpiresAt: &codeExpires,
		ExpiresAt:     now + seconds(k.config.PendingLogins),
	}
	// The same address carries on where it was, wrong guesses and all,
	// unless it's out of them: then the sign in is over, and asking again
	// starts a new one, with or without an account, so the code sent can be
	// used. The address's own caps on codes and guesses still hold.
	if pending := k.pendingEmailSignIn(r); pending != nil && pending.Address == address {
		guesses, err := guessesAt(r, attemptCodes(settings.key, pending.ID))
		if err != nil {
			return web.Fail(err)
		}
		if guesses < int64(settings.maxGuesses) {
			started.ID = pending.ID
		}
	}
	if found != nil {
		id := idOf(found)
		started.User, started.Credentials = emailSignInUser(&id), credentialsOf(found)
	}

	// Asking for a code is starting a sign in: one half done is over.
	forgetPendingLogin(r)

	if found != nil {
		code, issued, err := k.issueSignInCode(r, settings, started.ID)
		if err != nil {
			return web.Fail(err)
		}
		if issued != nil {
			started.CodeExpiresAt = &issued.ExpiresAt
			sent := started
			r.Background(func(ctx context.Context) error { return k.mailSignInCode(ctx, found, settings, sent, code) })
		}
	}
	if err := saveEmailSignIn(r, started); err != nil {
		return web.Fail(err)
	}

	if !wantsJSON(r) {
		return web.Redirect(k.loginURL(r)).With("status", "code-sent")
	}

	return statusWith(r, "code-sent", nil)
}

// typedAddress is the address the form sent, under Config.Username, or a
// 422 on it: required, a string, and 255 characters at most, as the PHP
// package's rules for it.
func (k *Keyring[U]) typedAddress(input map[string]any) (string, error) {
	field := k.config.Username
	label := attributeLabel(field)
	refuse := func(message string) error {
		return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{message}}}}
	}

	switch value := input[field].(type) {
	case nil:
	case string:
		typed := laravelTrimmed(value)
		if utf8.RuneCountInString(typed) > 255 {
			return "", refuse("The " + label + " field must not be greater than 255 characters.")
		}
		if typed != "" {
			return typed, nil
		}
	default:
		return "", refuse("The " + label + " field must be a string.")
	}

	return "", refuse("The " + label + " field is required.")
}

// sendingTo counts a code about to be sent to the address, and refuses it
// with a 429 on the username once it has been sent Limits.Codes in
// Limits.CodesPer, as the PHP package's Throttle::sendingSignIn(). It's
// keyed on the address typed, not its account, so it can't tell an address
// with an account from one without, in two buckets: browsers that finished
// a sign in to the address's account since its browsers were last
// forgotten, and everyone else, so a stranger asking can't use up the
// owner's codes.
//
// The account the address found (found, when it may sign in by email) is
// counted too, in the same buckets, as several ways of typing an address
// may find one account. Over that it reports quiet: send nothing, as for
// an address with no account, since a 429 there would say it has one.
func (k *Keyring[U]) sendingTo(r *web.Request, address string, found *U) (quiet bool, err error) {
	bucket, kind := "", "|sign-in|"
	var owner *account
	if found != nil {
		account := accountOf(k.config, found)
		owner = &account
		known, err := k.signedInBefore(r, account)
		if err != nil {
			return false, err
		}
		if known {
			bucket, kind = "|known", "|sign-in-known|"
		}
	}

	// The bucket comes before the address, which is as typed, so no address
	// can be typed to share the known browsers' count.
	key := sendKey("email-code" + kind + address)
	sent, err := hit(r, key, k.config.Limits.CodesPer)
	if err != nil {
		return false, err
	}
	if sent > int64(k.config.Limits.Codes) {
		wait, err := availableIn(r, key)
		if err != nil {
			return false, err
		}

		return false, throttledOn(r, k.config.Username, ReasonThrottled, countdownMessage(wait))
	}
	if owner == nil {
		return false, nil
	}

	sent, err = hit(r, sendKey("email-code|sign-in-account|"+owner.key()+bucket), k.config.Limits.CodesPer)

	return sent > int64(k.config.Limits.Codes), err
}

// guessingAt counts a guess at a code to sign in with, and reports whether
// the address it was asked for, or the account that address finds, has had
// too many, as the PHP package's Throttle::guessingSignIn(): as many as the
// codes it may be sent in Limits.CodesPer could take, MaxGuesses each.
// Counted whether or not there's an account, and answered as running out
// of guesses either way, so it says nothing about which. Without it, each
// of several ways of typing an address that find one account would bring
// its own codes' guesses. Browsers that signed in to the account before
// count apart, as for sending, so guessing elsewhere can't lock the owner
// out.
func (k *Keyring[U]) guessingAt(r *web.Request, pending *emailSignIn, settings codeSettings) (bool, error) {
	user, err := k.pendingUser(r, pending)
	if err != nil {
		return false, err
	}

	// The bucket comes before the address, which is as typed, so no address
	// can be typed to share the known browsers' count.
	counted := []string{settings.key + "|sign-in|" + pending.Address}
	if user != nil {
		owner := accountOf(k.config, user)
		known, err := k.signedInBefore(r, owner)
		if err != nil {
			return false, err
		}
		bucket := ""
		if known {
			bucket = "|known"
			counted[0] = settings.key + "|sign-in-known|" + pending.Address
		}
		counted = append(counted, settings.key+"|sign-in-account|"+owner.key()+bucket)
	}

	cap := int64(k.config.Limits.Codes) * int64(settings.maxGuesses)
	over := false
	for _, key := range counted {
		sum := sha1.Sum([]byte(key))
		guesses, err := hit(r, "keyring-guess:"+hex.EncodeToString(sum[:]), k.config.Limits.CodesPer)
		if err != nil {
			return false, err
		}
		over = over || guesses > cap
	}

	return over, nil
}

// randomCredentials stand in for an account's credentials in an email sign
// in for an address with no account: 64 hex characters, as credentialsOf
// gives, that no account has.
func randomCredentials() string {
	random := make([]byte, 32)
	_, _ = rand.Read(random)

	return hex.EncodeToString(random)
}

// sendKey is where a sending limit counts, as the PHP package's
// keyring-send: keys.
func sendKey(counted string) string {
	sum := sha1.Sum([]byte(counted))

	return "keyring-send:" + hex.EncodeToString(sum[:])
}

// issueSignInCode makes a code for the email sign in and keeps it in place
// of its last, as a challenge's are kept, or nil when the sign in is out
// of guesses: a code nobody could use isn't sent.
func (k *Keyring[U]) issueSignInCode(ctx context.Context, settings codeSettings, id string) (string, *issuedCode, error) {
	owner := attemptCodes(settings.key, id)
	guesses, err := guessesAt(ctx, owner)
	if err != nil || guesses >= int64(settings.maxGuesses) {
		return "", nil, err
	}

	code := generateCode(settings.length)
	issued, err := issueCode(ctx, settings, code, "email-code")
	if err != nil {
		return "", nil, err
	}
	if err := replaceCode(ctx, owner, issued); err != nil {
		return "", nil, err
	}

	return code, &issued, nil
}

// mailSignInCode emails the code to the user, in the verification_code
// email, with the sign-in link when emailed codes send one.
func (k *Keyring[U]) mailSignInCode(ctx context.Context, user *U, settings codeSettings, pending emailSignIn, code string) error {
	link := ""
	if k.config.Factors.EmailCodes.Link {
		var err error
		if link, err = k.signInLink(ctx, attempt{ID: pending.ID, ExpiresAt: pending.ExpiresAt}, code); err != nil {
			return err
		}
	}

	return k.emailCode(ctx, user, CodeRecipient{Name: settings.defaultName, ExpiresIn: settings.ttl}, code, link, true)
}

// signInWithEmailCode answers POST /login/email-code, as the PHP package's
// EmailSignInController::store(): the code typed for the email sign in
// this browser asked for. Without one, the browser starts again at the
// login page; out of guesses, it starts again too, the sign in forgotten.
// The caps on the address and its account, which look the account up, are
// counted inside the timebox, as the code is checked: signed in, on to the
// challenge, or refused as a wrong code or as out of guesses, in the same
// time for an address with no account.
func (k *Keyring[U]) signInWithEmailCode(r *web.Request) *web.Response {
	input, err := r.Bind[map[string]any]()
	if err != nil {
		return web.Fail(err)
	}
	if err := requiredString(input, "code"); err != nil {
		return web.Fail(err)
	}
	if utf8.RuneCountInString(stringField(input, "code")) > 32 {
		return web.Fail(invalidOn("code", "The code field must not be greater than 32 characters."))
	}

	pending := k.pendingEmailSignIn(r)
	if pending == nil {
		forgetEmailSignIn(r)

		return k.startAgainAtLogin(r, ReasonExpired, expiredMessage)
	}
	settings, _ := k.config.codeSettingsOf("email-code")
	codes := attemptCodes(settings.key, pending.ID)
	guesses, err := guessesAt(r, codes)
	if err != nil {
		return web.Fail(err)
	}
	// Out of guesses, with an account or without: only asking again, for a
	// new sign in, goes on from here.
	if guesses >= int64(settings.maxGuesses) {
		forgetEmailSignIn(r)

		return k.startAgainAtLogin(r, ReasonTooManyCodes, tooManyCodesMessage)
	}

	// The address, and its account, have a cap of their own across sign
	// ins and browsers. Counting it looks the account up, and costs more
	// with one, so it's inside the timebox: running out answers in the same
	// time with an account or without.
	box := k.startTimebox(r)
	over, err := k.guessingAt(r, pending, settings)
	if err != nil {
		box.wait()

		return web.Fail(err)
	}
	if over {
		forgetEmailSignIn(r)
		box.wait()

		return k.startAgainAtLogin(r, ReasonTooManyCodes, tooManyCodesMessage)
	}

	forgetPendingLogin(r)
	asked := ticked{remember: boolean(input["remember"]), trust: boolean(input["trust"])}

	result, identified, err := k.attemptEmailCode(r, pending, settings, input, asked)
	if err != nil {
		box.wait()

		return web.Fail(err)
	}

	if result.refused != nil {
		// A code for nobody counts a guess as a wrong one would, so running
		// out of guesses looks the same for any address.
		if !result.refused.throttled && !identified {
			if _, err := guessed(r, codes, pending.ExpiresAt-unixNow(r)); err != nil {
				box.wait()

				return web.Fail(err)
			}
		}
		box.wait()

		return web.Fail(k.refusedOn(r, settings.key, "code", *result.refused, ReasonInvalidCredentials, authFailed))
	}

	return answerOf(k.finishSignIn(r, result, asked))
}

// attemptEmailCode runs an email sign in up to signing in, as the PHP
// package's pipeline runs a first factor: under the address's limit, the
// sign in's user is identified (still there, their password and address as
// they were, and allowed to sign in by email), the code checked against
// the one kept for the sign in, and the steps after the proof, risk and
// the policy run as after a password. A right code is used up, the sign
// in forgotten, and the address verified if it wasn't. It also reports
// whether anybody was identified.
func (k *Keyring[U]) attemptEmailCode(r *web.Request, pending *emailSignIn, settings codeSettings, input map[string]any, asked ticked) (signInResult[U], bool, error) {
	key := settings.key

	if err := event.Dispatch(r, Attempting{Factor: key, Purpose: purposeLogin}); err != nil {
		return signInResult[U]{}, false, err
	}

	var identified *U
	stepRefused := false
	var result signInResult[U]
	check := func() (bool, error) {
		user, err := k.identifyEmailSignIn(r, pending)
		if err != nil || user == nil {
			return false, err
		}
		identified = user

		codes := attemptCodes(key, pending.ID)
		right, decided := k.decision(r, key)
		if decided {
			if right {
				if err := forgetCode(r, codes); err != nil {
					return false, err
				}
			}
		} else {
			sent, err := currentCode(r, codes)
			if err != nil {
				return false, err
			}
			// With no code on record (it expired, or the store lost it), a
			// guess still counts, as it does for an address with no
			// account, so running out of guesses looks the same.
			if !sent.sentFor(key) {
				_, err := guessed(r, codes, pending.ExpiresAt-unixNow(r))

				return false, err
			}
			if right, _, err = checkCode(r, codes, sent, stringField(input, "code"), pending.ExpiresAt-unixNow(r), settings); err != nil {
				return false, err
			}
		}
		k.noteCheck(r, key, right)
		if !right {
			return false, nil
		}

		// The address it went to is proven, while it's still the
		// account's (claimEmailSignInAddress). Otherwise the guess counts,
		// as one at a sign in the account can't use does, and the sign in
		// carries on as after a wrong code. Used up, the sign in is over.
		if allowed, err := k.claimEmailSignInAddress(r, user, pending); err != nil || !allowed {
			if err == nil {
				_, err = guessed(r, codes, pending.ExpiresAt-unixNow(r))
			}

			return false, err
		}
		forgetEmailSignIn(r)

		proof := emailSignInAuthenticator().wouldProve(unixNow(r))
		if err := event.Dispatch(r, FactorVerified[U]{User: user, Factor: key}); err != nil {
			return false, err
		}

		owner := accountOf(k.config, user)
		authenticators, err := loadAuthenticators(r, k.config, owner, k.hasPassword(r, user))
		if err != nil {
			return false, err
		}

		proved := []verification{proof}
		steps := &StepContext[U]{
			User: user, Factor: key, Identifying: true,
			Attempt:  Attempt{Purpose: purposeLogin, Remember: asked.remember, Verifications: []Verification{verificationOf(proof)}},
			errorKey: "code", owner: owner,
		}
		required, err := k.runSteps(r, steps, authenticators, nil)
		if err != nil || required == nil {
			stepRefused = err == nil

			return false, err
		}

		if required.isMetBy(proved) {
			result.user, result.proved = user, proved
		} else {
			started := startAttempt(r, k.config, user, proved, *required, asked)
			steps.Attempt.noteOn(&started)
			result.pending = &started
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

		return event.Dispatch(r, FactorFailed[U]{User: identified, Factor: key, Purpose: purposeLogin, Identifying: true})
	}

	throttled, err := throttle(r, ipLimits(key, clientIP(r), k.config.Limits), k.config.Limits, check, onFailed)
	if err != nil {
		return signInResult[U]{}, identified != nil, err
	}

	switch throttled.result {
	case failed:
		return signInResult[U]{refused: &signInRefusal{}}, identified != nil, nil
	case lockedOut:
		if !throttled.announced {
			if err := event.Dispatch(r, Lockout{Factor: key, RetryAfter: throttled.retryAfter}); err != nil {
				return signInResult[U]{}, identified != nil, err
			}
		}

		return signInResult[U]{refused: &signInRefusal{throttled: true, retryAfter: throttled.retryAfter}}, identified != nil, nil
	}

	return result, true, nil
}

// claimEmailSignInAddress reports whether the code just typed still signs
// the user in, as the PHP package's EmailCode::claimAddress(): while their
// password and address are the ones they had when it was sent, which
// pendingUser found them with. An address changed since, by a confirmed
// email change say, went to someone else, so the code proves nothing about
// it now. Likewise for an account the users no longer find, a deleted one
// among them.
//
// With email verification on, an unverified address is marked verified by
// it. Whoever registered the address may still be signed in: their
// sessions end now it's the owner's. This sign in isn't registered yet, so
// it isn't among them. It says false, leaving the account unverified, when
// a way in was stored since the account was looked up
// (storedSignInMethod): whoever registered the address, still signed in,
// could have saved a password or a passkey in between, and it would
// outlive the verification.
//
// Checked, signed out and verified under the owner's lock and the user's
// row (changing), as saving a sign-in method and confirming an email
// change are, so one waits for the other, and a method saved after this
// finds its session ended. The sessions end before the address is marked,
// so a failure part way, as on SQLite where there's no transaction to roll
// back, leaves it unverified. An email change waiting for confirmation
// (whoever registered the address may have asked for it) is cancelled
// outside the row, which confirming or undoing one takes after the
// change's own: before, once the account has been checked again, and
// after, for one asked for in between.
func (k *Keyring[U]) claimEmailSignInAddress(r *web.Request, user *U, pending *emailSignIn) (bool, error) {
	owner := accountOf(k.config, user)
	verifying := k.config.Features.EmailVerification
	sentTo := func(fresh *U) bool {
		return subtle.ConstantTimeCompare([]byte(pending.Credentials), []byte(credentialsOf(fresh))) == 1
	}
	stillAllowed := func(ctx context.Context, fresh *U) (bool, error) {
		stored, err := k.storedSignInMethod(ctx, fresh)

		return !stored, err
	}

	if verifying {
		before, err := k.findUser(r, owner.id)
		if err != nil {
			return false, err
		}
		if before != nil && !emailVerified(before) && sentTo(before) {
			allowed, err := stillAllowed(r, before)
			if err != nil {
				return false, err
			}
			if allowed {
				if err := cancelEmailChanges(r, k.config, owner); err != nil {
					return false, err
				}
			}
		}
	}

	allowed, marked := false, false
	err := changing(r, owner, func(ctx context.Context) error {
		fresh, err := k.findUser(ctx, owner.id)
		if err != nil || fresh == nil || !sentTo(fresh) {
			return err
		}
		// The user signing in is as it's stored from here on.
		*user = *fresh
		// Verified, or verified meanwhile.
		if !verifying || emailVerified(fresh) {
			allowed = true

			return nil
		}
		if ok, err := stillAllowed(ctx, fresh); err != nil || !ok {
			return err
		}
		if _, err := k.signOutEverywhereButEmailChanges(ctx, user, reasonRevoked); err != nil {
			return err
		}
		if err := k.recordVerified(ctx, user); err != nil {
			return err
		}
		allowed, marked = true, true

		return nil
	})
	if err != nil || !marked {
		return allowed, err
	}

	// Once the locks have gone: the email changes for one asked for in
	// between, and the event, so no listener runs while they're held.
	if err := cancelEmailChanges(r, k.config, owner); err != nil {
		return true, err
	}

	return true, event.Dispatch(r, Verified[U]{User: user})
}

// identifyEmailSignIn is who the email sign in is for: its user, while
// they're still there, their password and address as they were when the
// code was asked for, and they may sign in by email. Anyone else is
// nobody.
func (k *Keyring[U]) identifyEmailSignIn(r *web.Request, pending *emailSignIn) (*U, error) {
	user, err := k.pendingUser(r, pending)
	if err != nil || user == nil {
		return nil, err
	}
	if allowed, err := k.allowsSignInBy(r, user, true); err != nil || !allowed {
		return nil, err
	}

	return user, nil
}

// pendingUser is the account the email sign in was asked for, while it's
// still there with the password and address it had when the code was
// sent, as the PHP package's EmailSignIns::user(), or nil.
func (k *Keyring[U]) pendingUser(r *web.Request, pending *emailSignIn) (*U, error) {
	id, ok := pending.userID()
	if !ok {
		return nil, nil
	}
	user, err := k.users.Find(r, strconv.FormatInt(id, 10))
	if err != nil || user == nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(pending.Credentials), []byte(credentialsOf(user))) != 1 {
		return nil, nil
	}

	return user, nil
}
