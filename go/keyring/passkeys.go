package keyring

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/validation"
	"go.laravel.com/web"
	"golang.org/x/net/idna"

	"keyringauth.com/go/webauthn"
)

// Passkeys, as the PHP package's WebAuthn::passkeys() factor and its
// Ceremonies check them: signing in with one alone (GET
// /login/passkey/options for a challenge any of the site's passkeys can
// sign, POST /login/passkey with the answer), and answering the challenge
// and confirm pages as a second factor. The webauthn package checks the
// answers; everything stored or sent stays in the PHP package's formats:
//
//   - The options are the JSON the PHP package sends and keeps.
//   - A passkey's public_key is web-auth/webauthn-lib's CredentialRecord
//     JSON, read for each answer and written back in that library's order
//     with the new count and backup flags, its sign_count the count, and
//     its meta the backup flags, all under the row's lock.
//   - A challenge is used once, right or wrong: taken out of the session
//     (or the attempt) and remembered as spent in the cache until it would
//     have run out, as the PHP package's SpentChallenges, so a copy of the
//     session that still holds it can't answer it again.
//
// Adding a passkey (enrollment) is in enrollment.go.

// passkeyLoginOptionsKey is where the options of a sign in with a passkey
// alone are kept in the session, as the PHP package's
// WebAuthn::LOGIN_OPTIONS for the passkey factor.
const passkeyLoginOptionsKey = "keyring.webauthn.login.passkey"

// userHandles is the keyed hash purpose of user handles, the PHP package's
// KeyedHash::USER_HANDLES.
const userHandles = "webauthn-user-handles"

// authFailed is the PHP package's auth.failed, which a sign in that names
// nobody it can let in is refused with.
const authFailed = "These credentials do not match our records."

// relyingPartyOf is the site passkeys are checked for, as the PHP package's
// Ceremonies works it out, refusing what no browser could ever answer, as
// the Rust crate's audit fix does at startup: the relying party ID is the
// one set, else APP_URL's host, else localhost; the origins are the ones
// set, else APP_URL's, each a full URL whose host is the ID or under it.
// Hosts are taken in their ASCII form (see asciiHost), as browsers send
// them.
func relyingPartyOf(cfg WebAuthn, appURL string) (webauthn.RelyingParty, error) {
	id := cfg.RelyingPartyID
	if id == "" {
		id = "localhost"
		if parsed, err := url.Parse(appURL); err == nil && parsed.Hostname() != "" {
			if host, ok := asciiHost(parsed.Hostname()); ok {
				id = host
			}
		}
	}

	listed, source := cfg.Origins, "WebAuthn.Origins"
	if len(listed) == 0 {
		listed, source = []string{appURL}, "APP_URL"
	}

	rp := webauthn.RelyingParty{ID: id, MinimumRSABits: max(cfg.MinimumRSABits, webauthn.ShortestRSAKey)}
	for _, origin := range listed {
		ascii, ok := asciiOrigin(origin)
		normalized, valid := webauthn.NormalizeOrigin(ascii, true)
		if !ok || !valid {
			return rp, fmt.Errorf("keyring: %s has %q, which isn't a full URL. Keyring checks passkey answers against it, so give an origin such as https://example.com", source, origin)
		}
		parsed, _ := url.Parse(normalized)
		host := parsed.Hostname()
		if host != id && !strings.HasSuffix(host, "."+id) {
			return rp, fmt.Errorf("keyring: the passkey relying party ID %q isn't the host of %q or a parent domain of it, so no browser would make a passkey for it. Set WebAuthn.RelyingPartyID to %q or a domain it's under", id, origin, host)
		}
		if !slices.Contains(rp.Origins, normalized) {
			rp.Origins = append(rp.Origins, normalized)
		}
	}
	rp.Algorithms = passkeyAlgorithms(cfg)

	return rp, nil
}

// mlDSAAvailable reports whether this build can check ML-DSA signatures,
// which a build against the FIPS 140-3 Go Cryptographic Module v1.0.0
// can't. The tests swap it.
var mlDSAAvailable = webauthn.MLDSAAvailable

// passkeyAlgorithms are the COSE numbers of the algorithms cfg lists, in
// its order: the ones offered to a browser, and the only ones a key may
// sign with. ML-DSA is left out where this build can't check it, as the
// PHP package leaves it out on an OpenSSL older than 3.5.
func passkeyAlgorithms(cfg WebAuthn) []int64 {
	var algorithms []int64
	for _, name := range cfg.Algorithms {
		if algorithm, ok := webauthn.AlgorithmNamed(name); ok && (!webauthn.IsMLDSA(algorithm) || mlDSAAvailable()) {
			algorithms = append(algorithms, algorithm)
		}
	}

	return algorithms
}

// hostToASCII turns a domain into its ASCII form as the WHATWG URL
// Standard's domain to ASCII does, which PHP's Uri\WhatWg\Url follows for
// getAsciiHost(): UTS #46 processing, not transitional, with the URL
// Standard's bidi and joiner rules, but without STD3's ASCII rules, the
// hyphen checks or DNS lengths. The lexbor PHP 8.5 ships skips the bidi
// and joiner rules, so PHP takes some hosts that are refused here.
var hostToASCII = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.Transitional(false),
	idna.StrictDomainName(false),
	idna.CheckHyphens(false),
	idna.VerifyDNSLength(false),
)

// asciiHost is a URL's host as PHP's getAsciiHost() gives it: a domain in
// its ASCII (punycode) form, lowercase, which is what a browser sends in
// an answer's origin and hashes as the relying party ID, and an IP address
// lowercased. False for a domain that has no ASCII form.
func asciiHost(host string) (string, bool) {
	if net.ParseIP(host) != nil {
		// Lowercase, as NormalizeOrigin writes an origin's host.
		return strings.ToLower(host), true
	}
	ascii, err := hostToASCII.ToASCII(host)
	if err != nil || ascii == "" {
		return "", false
	}

	return ascii, true
}

// asciiOrigin is a configured origin with its host in its ASCII form, for
// NormalizeOrigin, or as it is when it has no host, for NormalizeOrigin to
// refuse. False for a host with no ASCII form, which PHP's Url::parse()
// refuses as no URL.
func asciiOrigin(origin string) (string, bool) {
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Hostname() == "" || parsed.Opaque != "" {
		return origin, true
	}
	host, ok := asciiHost(parsed.Hostname())
	if !ok {
		return "", false
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := parsed.Port(); port != "" {
		host += ":" + port
	}

	return parsed.Scheme + "://" + host, true
}

// passkeyOptions are new request options for one of allow to sign, or any
// of the site's passkeys when it's empty, as the PHP package's
// Ceremonies::requestOptions(): 32 random bytes, the relying party, the
// keys with their transports, user verification required or preferred, and
// how long the browser waits. They're returned as the browser gets them,
// and as they're kept to check the answer against.
func (k *Keyring[U]) passkeyOptions(allow []authenticator, required bool) (webauthn.RequestOptions, string, error) {
	challenge := make([]byte, 32)
	// crypto/rand.Read never fails, and panics where it can't read.
	_, _ = rand.Read(challenge)
	options := webauthn.RequestOptions{
		Challenge:        webauthn.Encode(challenge),
		Timeout:          max(1, k.config.WebAuthn.Timeout.Milliseconds()),
		RPID:             k.relying.ID,
		AllowCredentials: []webauthn.Descriptor{},
		UserVerification: "preferred",
	}
	if required {
		options.UserVerification = "required"
	}
	for _, key := range allow {
		if key.CredentialID == nil {
			continue
		}
		var transports []string
		if key.Transports != nil {
			_ = json.Unmarshal([]byte(*key.Transports), &transports)
		}
		options.AllowCredentials = append(options.AllowCredentials, webauthn.Descriptor{Type: "public-key", ID: *key.CredentialID, Transports: transports})
	}

	kept, err := json.Marshal(options)

	return options, string(kept), err
}

// maxLoginOptions is how many pending usernameless challenges one browser
// session keeps at once so multiple open login tabs, React StrictMode
// double-mounts, or conditional autofill beside an explicit click do not
// overwrite each other.
const maxLoginOptions = 5

// keptLoginOption is one pending usernameless passkey challenge in the session.
type keptLoginOption struct {
	Options   string `json:"options"`
	ExpiresAt int64  `json:"expires_at"`
	Seq       int64  `json:"seq,omitempty"`
}

// keptLoginOptions are the usernameless passkey challenges in the session.
// Top-level Options and ExpiresAt keep the newest entry for rolling upgrades.
type keptLoginOptions struct {
	Options    string                     `json:"options"`
	ExpiresAt  int64                      `json:"expires_at"`
	Challenges map[string]keptLoginOption `json:"challenges,omitempty"`
}

// showPasskeyOptions answers GET /login/passkey/options: a challenge for
// any of the site's passkeys to sign, which the browser hands to
// navigator.credentials.get(), as the PHP package's loginOptions(). It
// always asks the key to verify the user, which is what makes a passkey
// enough alone, and is kept in a bounded per-session window for
// LoginOptionsFor (never less than the browser waits).
func (k *Keyring[U]) showPasskeyOptions(r *web.Request) *web.Response {
	options, kept, err := k.passkeyOptions(nil, true)
	if err != nil {
		return web.Fail(err)
	}

	now := unixNow(r)
	lifetime := max(seconds(k.config.WebAuthn.LoginOptionsFor), int64(math.Ceil(float64(options.Timeout)/1000)))
	expiresAt := now + lifetime

	existing, _ := r.Session().Value[keptLoginOptions](passkeyLoginOptionsKey)
	challenges := storedLoginOptions(existing, now)
	if options.Challenge != "" {
		var nextSeq int64
		for _, entry := range challenges {
			if entry.Seq > nextSeq {
				nextSeq = entry.Seq
			}
		}
		nextSeq++
		challenges[options.Challenge] = keptLoginOption{Options: kept, ExpiresAt: expiresAt, Seq: nextSeq}
		for len(challenges) > maxLoginOptions {
			oldestKey := ""
			var oldest keptLoginOption
			for key, entry := range challenges {
				if key == options.Challenge {
					continue
				}
				if oldestKey == "" || entry.ExpiresAt < oldest.ExpiresAt || (entry.ExpiresAt == oldest.ExpiresAt && entry.Seq < oldest.Seq) {
					oldestKey = key
					oldest = entry
				}
			}
			if oldestKey == "" {
				break
			}
			delete(challenges, oldestKey)
		}
	}

	r.Session().Put(passkeyLoginOptionsKey, keptLoginOptions{
		Options:    kept,
		ExpiresAt:  expiresAt,
		Challenges: challenges,
	})

	return web.JSON(struct {
		Options webauthn.RequestOptions `json:"options"`
	}{options})
}

// pullLoginOptions takes the matching options of a sign in with a passkey
// alone out of the session, if they're still good, and spends them on the
// server too, as the PHP package's pullLoginOptions(): taking them uses them
// up whatever comes of the answer. Empty for none, ones that ran out, or ones
// spent already.
func pullLoginOptions(r *web.Request, incomingChallenge string) (string, error) {
	stored, ok := r.Session().Value[keptLoginOptions](passkeyLoginOptionsKey)
	if !ok {
		r.Session().Forget(passkeyLoginOptionsKey)
		return "", nil
	}

	now := unixNow(r)
	challenges := storedLoginOptions(stored, now)
	if len(challenges) == 0 {
		r.Session().Forget(passkeyLoginOptionsKey)
		return "", nil
	}

	var entry keptLoginOption
	if incomingChallenge != "" {
		matched, found := challenges[incomingChallenge]
		if !found {
			return "", nil
		}
		entry = matched
		delete(challenges, incomingChallenge)
	} else {
		// A malformed credential with no readable challenge still spends the
		// newest pending challenge, preserving single-use semantics.
		latestKey := optionChallenge(stored.Options)
		if _, found := challenges[latestKey]; !found {
			latestKey = ""
			var latest keptLoginOption
			for key, candidate := range challenges {
				if latestKey == "" || candidate.ExpiresAt > latest.ExpiresAt || (candidate.ExpiresAt == latest.ExpiresAt && candidate.Seq > latest.Seq) {
					latestKey = key
					latest = candidate
				}
			}
		}
		entry = challenges[latestKey]
		delete(challenges, latestKey)
	}

	if len(challenges) == 0 {
		r.Session().Forget(passkeyLoginOptionsKey)
	} else {
		var latest keptLoginOption
		for _, candidate := range challenges {
			if latest.Options == "" || candidate.ExpiresAt > latest.ExpiresAt || (candidate.ExpiresAt == latest.ExpiresAt && candidate.Seq > latest.Seq) {
				latest = candidate
			}
		}
		r.Session().Put(passkeyLoginOptionsKey, keptLoginOptions{
			Options:    latest.Options,
			ExpiresAt:  latest.ExpiresAt,
			Challenges: challenges,
		})
	}

	return spendChallenge(r, entry.Options, entry.ExpiresAt)
}

func storedLoginOptions(stored keptLoginOptions, now int64) map[string]keptLoginOption {
	entries := map[string]keptLoginOption{}
	if len(stored.Challenges) > 0 {
		for challenge, entry := range stored.Challenges {
			if challenge != "" && entry.Options != "" && entry.ExpiresAt >= now {
				entries[challenge] = entry
			}
		}
		return entries
	}
	if stored.Options != "" && stored.ExpiresAt >= now {
		if challenge := optionChallenge(stored.Options); challenge != "" {
			entries[challenge] = keptLoginOption{Options: stored.Options, ExpiresAt: stored.ExpiresAt}
		}
	}
	return entries
}

func optionChallenge(optionsJSON string) string {
	var decoded struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal([]byte(optionsJSON), &decoded) != nil {
		return ""
	}
	return decoded.Challenge
}

func credentialChallenge(credential any) string {
	if text, ok := credential.(string); ok {
		var decoded any
		if json.Unmarshal([]byte(text), &decoded) != nil {
			return ""
		}
		credential = decoded
	}
	fields, ok := credential.(map[string]any)
	if !ok {
		return ""
	}
	response, ok := fields["response"].(map[string]any)
	if !ok {
		return ""
	}
	raw, ok := response["clientDataJSON"].(string)
	if !ok || raw == "" {
		return ""
	}
	decoded, ok := webauthn.DecodeNoPadding(raw)
	if !ok {
		return ""
	}
	var clientData struct {
		Challenge string `json:"challenge"`
	}
	if json.Unmarshal(decoded, &clientData) != nil {
		return ""
	}
	return clientData.Challenge
}

// spendChallenge returns the options of a challenge nobody has answered
// yet, and empty for one that has been, as the PHP package's
// SpentChallenges: asking is what uses it up, in the cache, until the
// challenge would have run out anyway, so of two requests that answer it
// together, or a copy of the session that still holds it, one finds it
// spent. The key is short and of one length, as some stores cap a key's.
func spendChallenge(ctx context.Context, options string, expiresAt int64) (string, error) {
	sum := sha1.Sum([]byte(options))
	lasts := max(expiresAt-unixNow(ctx), 1) + 1

	first, err := cache.Add(ctx, "keyring:challenge:"+hex.EncodeToString(sum[:]), true, time.Duration(lasts)*time.Second)
	if err != nil || !first {
		return "", err
	}

	return options, nil
}

// signInWithPasskey answers POST /login/passkey {credential}: a sign in
// with the answer to the options above, as the PHP package's attempt()
// runs the passkey factor, or a refusal as the error. The passkey names
// its own account, so the only limit before the answer is checked is the
// address's. A passkey that verified the user is two factors, and signs
// in under the default policy, a second factor or not; one that didn't is
// refused as any wrong answer is, as the options asked for it. A policy
// that asks for more goes on to the challenge, as after a password.
func (k *Keyring[U]) signInWithPasskey(r *web.Request) (*web.Response, error) {
	// A sign in that was half done in this browser is over.
	startingSignIn(r)

	input, err := r.Bind[map[string]any]()
	if err != nil {
		return nil, err
	}
	asked := ticked{remember: boolean(input["remember"]), trust: boolean(input["trust"])}

	box := k.startTimebox(r)
	result, err := k.attemptPasskey(r, input, asked)
	if err != nil {
		box.wait()

		return nil, err
	}

	if result.refused != nil {
		box.wait()

		return nil, k.refusedOn(r, "passkey", "credential", *result.refused, ReasonInvalidCredentials, authFailed)
	}

	return k.finishSignIn(r, result, asked)
}

// attemptPasskey runs a sign in with a passkey alone up to signing in.
// The options are taken out of the session, and spent on the server,
// before anyone is looked up: an answer from a key nobody has does the
// same work, and spends them all the same.
func (k *Keyring[U]) attemptPasskey(r *web.Request, input map[string]any, asked ticked) (signInResult[U], error) {
	const factor = "passkey"

	if err := event.Dispatch(r, Attempting{Factor: factor, Purpose: purposeLogin}); err != nil {
		return signInResult[U]{}, err
	}

	// Only the address's limit counts a passkey alone, as the PHP package's
	// Throttle::limitsFor() for an attempt that doesn't know its account
	// yet: nothing is ever refused for the account here.
	limits := ipLimits(factor, clientIP(r), k.config.Limits)

	// Who the key is, once it names someone who can be loaded, and whether
	// it answered with a count that didn't go up. A failure before then is
	// nobody's.
	var identified *U
	var passkey *authenticator
	cloned := false

	var result signInResult[U]
	// Whether a step of the pipeline refused a right answer: refused as a
	// wrong one, without saying the factor failed.
	stepRefused := false
	check := func() (bool, error) {
		if err := requiredCredential(input); err != nil {
			return false, err
		}
		answer, _ := webauthn.ParseAssertion(input["credential"])

		options, err := pullLoginOptions(r, credentialChallenge(input["credential"]))
		if err != nil || answer == nil {
			return false, err
		}

		found, user, err := k.identifyPasskey(r, answer)
		if err != nil || found == nil {
			return false, err
		}
		identified, passkey = user, found

		var checked passkeyCheck
		if passes, decided := k.decision(r, factor); decided {
			// A test may decide the answer itself (keyringtest.Fake),
			// proving what the passkey's row says it would.
			k.noteCheck(r, factor, passes)
			if !passes {
				return false, nil
			}
			// Marked as used, as the PHP package's VerifyFactor marks a
			// faked pass's authenticator.
			if err := markUsed(r, found.ID); err != nil {
				return false, err
			}
			proved := found.wouldProve(unixNow(r))
			checked = passkeyCheck{proof: &proved, userVerified: true}
		} else {
			if options == "" {
				k.noteCheck(r, factor, false)

				return false, nil
			}

			checked, err = k.checkPasskey(r, *found, answer, options)
			if err != nil {
				return false, err
			}
			cloned = checked.cloned
			// The options asked the key to verify the user, and the check
			// enforces it, but what makes a passkey enough alone is
			// checked here, where it's relied on, as the Rust crate's
			// audit has it.
			k.noteCheck(r, factor, checked.proof != nil && checked.userVerified)
		}
		if checked.proof == nil || !checked.userVerified {
			return false, nil
		}

		if err := event.Dispatch(r, FactorVerified[U]{User: user, Factor: factor}); err != nil {
			return false, err
		}

		owner := accountOf(k.config, user)
		authenticators, err := loadAuthenticators(r, k.config, owner, k.hasPassword(r, user))
		if err != nil {
			return false, err
		}

		// The pipeline's steps, as after a password: one Keyring can't
		// check would be skipped, so the sign in is refused instead.
		proved := []verification{*checked.proof}
		steps := &StepContext[U]{
			User: user, Factor: factor, Identifying: true,
			Attempt:  Attempt{Purpose: purposeLogin, Remember: asked.remember, Verifications: []Verification{verificationOf(*checked.proof)}},
			errorKey: "credential", owner: owner,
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
			return event.Dispatch(r, Lockout{Factor: factor, RetryAfter: retryAfter})
		}
		// The passkey was right: a step refused it.
		if stepRefused {
			return nil
		}

		// Said once the failure is counted, as the Rust crate's audit has
		// it, and before the failure, as the PHP package dispatches it from
		// the check.
		var said error
		failure := FactorFailed[U]{User: identified, Factor: factor, Purpose: purposeLogin, Identifying: true}
		if passkey != nil {
			failure.AuthenticatorID = passkey.ID
			if cloned {
				said = event.Dispatch(r, CloneSuspected[U]{User: identified, Factor: factor, AuthenticatorID: passkey.ID, Name: passkey.Name})
			}
		}

		return errors.Join(said, event.Dispatch(r, failure))
	}

	throttled, err := throttle(r, limits, k.config.Limits, check, onFailed)
	if err != nil {
		return signInResult[U]{}, err
	}

	switch throttled.result {
	case failed:
		return signInResult[U]{refused: &signInRefusal{}}, nil
	case lockedOut:
		if !throttled.announced {
			if err := event.Dispatch(r, Lockout{Factor: factor, RetryAfter: throttled.retryAfter}); err != nil {
				return signInResult[U]{}, err
			}
		}

		return signInResult[U]{refused: &signInRefusal{throttled: true, retryAfter: throttled.retryAfter}}, nil
	}

	return result, nil
}

// requiredCredential refuses an answer with no credential, as the PHP
// package's passkey rules: required, so not missing, null, blank or an
// empty list or object.
func requiredCredential(input map[string]any) error {
	empty := false
	switch credential := input["credential"].(type) {
	case nil:
		empty = true
	case string:
		empty = laravelTrimmed(credential) == ""
	case []any:
		empty = len(credential) == 0
	case map[string]any:
		empty = len(credential) == 0
	}
	if !empty {
		return nil
	}

	return &web.InputError{Fields: validation.Errors{{Field: "credential", Messages: []string{"The credential field is required."}}}}
}

// identifiedPasskey is a passkey's row as identifyPasskey reads it.
type identifiedPasskey struct {
	storedAuthenticator
	AuthenticatableID int64 `db:"authenticatable_id"`
}

// identifyPasskey finds whose passkey an answer is from, as the PHP
// package's identify(): the confirmed passkey with the answer's credential
// ID, and its user, loaded with Find, as the PHP package loads an
// authenticator's owner (FindForLogin is for a name someone typed). One
// stored under another user type than Config.AuthenticatableType belongs
// to another kind of account, and one whose user can't be loaded is
// nobody's.
func (k *Keyring[U]) identifyPasskey(r *web.Request, answer *webauthn.Assertion) (*authenticator, *U, error) {
	rows, err := db.Table("keyring_authenticators").
		Select("id", "authenticatable_type", "authenticatable_id", "factor", "name", "meta", "created_at", "is_default", "confirmed_at", "secret", "credential_id", "transports").
		Where("factor", "=", "passkey").
		Where("credential_id", "=", webauthn.Encode(answer.RawID)).
		WhereNotNull("confirmed_at").
		Limit(1).
		Get[identifiedPasskey](r)
	if err != nil || len(rows) == 0 || rows[0].Type != k.config.AuthenticatableType {
		return nil, nil, err
	}

	user, err := k.users.Find(r, strconv.FormatInt(rows[0].AuthenticatableID, 10))
	if err != nil || user == nil {
		return nil, nil, err
	}
	// Someone who may not be signed in here, as the PHP package's
	// VerifyFactor finds nobody for them: an address registered but not
	// verified, from a browser that didn't follow its link.
	if !k.allowsSignIn(r, user) {
		return nil, nil, nil
	}

	found := rows[0].authenticator
	found.verifiesUser = k.config.WebAuthn.RequireUserVerification || metaValue(found.Meta, "user_verified") == true

	return &found, user, nil
}

// passkeyCheck is how checking a passkey's answer went.
type passkeyCheck struct {
	// proof is what a right answer proved, nil for a wrong one.
	proof        *verification
	userVerified bool
	// cloned is a signature by the key with a count that didn't go up,
	// which can mean it was copied: refused, and worth saying so.
	cloned bool
}

// passkeyRow is the part of a passkey's row an answer is checked against
// and changes.
type passkeyRow struct {
	PublicKey *string `db:"public_key"`
	Meta      *string `db:"meta"`
}

// checkPasskey checks an answer from the passkey against the options it
// answers, and stores what it changed under the row's lock, as the PHP
// package's verify() does with consume(), so two answers can't both pass
// one stored count and a slower write can't lower it: the record's count,
// its backup flags (and whether the key has verified the user, once it
// does), sign_count, and the backup flags in meta, which the key reports
// again on every sign in.
func (k *Keyring[U]) checkPasskey(ctx context.Context, passkey authenticator, answer *webauthn.Assertion, kept string) (passkeyCheck, error) {
	var options webauthn.RequestOptions
	if json.Unmarshal([]byte(kept), &options) != nil {
		return passkeyCheck{}, nil
	}

	var checked passkeyCheck
	_, err := holdAuthenticator(ctx, passkey.ID, []string{"public_key", "meta"}, func(ctx context.Context, row passkeyRow) (db.Values, bool, error) {
		if row.PublicKey == nil {
			return nil, false, nil
		}
		record, ok := parsePasskeyRecord(*row.PublicKey)
		if !ok {
			return nil, false, nil
		}

		err := k.relying.VerifyAssertion(answer, options, webauthn.Credential{
			ID:             record.credentialID,
			PublicKey:      record.publicKey,
			UserHandle:     record.userHandle,
			Counter:        record.counter,
			BackupEligible: record.backupEligible,
		})
		if err != nil {
			checked.cloned = errors.Is(err, webauthn.ErrCounter)

			return nil, false, nil
		}

		// As webauthn-lib updates a record after an assertion.
		eligible, backedUp, verified := answer.BackupEligible(), answer.BackedUp(), answer.UserVerified()
		record.counter = int64(answer.SignCount())
		if record.backupEligible == nil {
			record.backupEligible = &eligible
		}
		record.backupStatus = &backedUp
		if record.uvInitialized != nil && !*record.uvInitialized {
			record.uvInitialized = &verified
		}
		stored, err := record.json()
		if err != nil {
			return nil, false, err
		}
		meta, err := withMeta(row.Meta, "backup_eligible", eligible)
		if err != nil {
			return nil, false, err
		}
		if meta, err = withMeta(&meta, "backed_up", backedUp); err != nil {
			return nil, false, err
		}

		categories := []string{possession}
		if verified {
			categories = append(categories, inherence)
		}
		id := passkey.ID
		checked = passkeyCheck{
			proof: &verification{
				Factor: "passkey", Authenticator: &id, Categories: categories, PhishingResistant: true,
				At: unixNow(ctx), DeviceBound: !eligible,
			},
			userVerified: verified,
		}

		return db.Values{"public_key": stored, "sign_count": record.counter, "meta": meta}, true, nil
	})
	if err != nil {
		return passkeyCheck{}, err
	}

	return checked, nil
}

// verifyPasskey checks a passkey's answer on the challenge or confirm page,
// as the PHP package's WebAuthn::verify(): against the options the page
// kept in the attempt, taken out of it and spent on the server before the
// answer is looked at, so a failure can't be tried again. The browser may
// answer with any of the user's eligible passkeys for this challenge, not
// just the one the page showed. Options from a sign in with a passkey alone
// never count here.
func verifyPasskey[U any](k *Keyring[U], r *web.Request, _ *U, current *attempt, shown authenticator, candidates []authenticator, input map[string]any) (*verification, error) {
	answer, _ := webauthn.ParseAssertion(input["credential"])

	var kept string
	if state, ok := current.State["passkey"].(map[string]any); ok {
		kept, _ = state["options"].(string)
	}
	delete(current.State, "passkey")
	options := ""
	if kept != "" {
		var err error
		if options, err = spendChallenge(r, kept, current.ExpiresAt); err != nil {
			return nil, err
		}
	}
	if answer == nil || options == "" {
		return nil, nil
	}

	answered := shown
	if id := webauthn.Encode(answer.RawID); shown.CredentialID == nil || *shown.CredentialID != id {
		at := slices.IndexFunc(candidates, func(a authenticator) bool {
			return a.Factor == "passkey" && a.CredentialID != nil && *a.CredentialID == id
		})
		if at < 0 {
			return nil, nil
		}
		answered = candidates[at]
	}

	checked, err := k.checkPasskey(r, answered, answer, options)
	if err != nil {
		return nil, err
	}
	if checked.cloned {
		current.suspected = &answered
	}

	return checked.proof, nil
}

// passkeyChallenge is what the challenge or confirm page sends for a
// passkey, as the PHP package's WebAuthn::challenge(): new options for any
// of the user's passkeys to sign, kept in the attempt to check the answer
// against. They ask the key to verify the user when the factor does.
func (k *Keyring[U]) passkeyChallenge(shown *attempt, authenticators []authenticator) (map[string]any, error) {
	var keys []authenticator
	for _, a := range authenticators {
		if a.Factor == "passkey" {
			keys = append(keys, a)
		}
	}

	options, kept, err := k.passkeyOptions(keys, k.config.WebAuthn.RequireUserVerification)
	if err != nil {
		return nil, err
	}
	if shown.State == nil {
		shown.State = map[string]any{}
	}
	shown.State["passkey"] = map[string]any{"options": kept}

	return map[string]any{"options": options}, nil
}

// passkeyRecord is a passkey's public_key: web-auth/webauthn-lib's
// CredentialRecord JSON, read as its denormalizer reads it and written as
// its normalizer writes it, so a record either side writes reads the same
// on the other.
type passkeyRecord struct {
	credentialID    []byte
	kind            string
	transports      any
	attestationType string
	// trustPath is the attestation's certificates, as {"x5c": [...]}, or
	// none ([]).
	trustPath  any
	aaguid     string
	publicKey  []byte
	userHandle []byte
	counter    int64
	otherUI    any
	// The backup flags and whether the key has verified the user, nil
	// where the record never noted them.
	backupEligible *bool
	backupStatus   *bool
	uvInitialized  *bool
}

// uuidPattern is an AAGUID as Symfony's Uuid::fromString() takes one here:
// RFC 4122's hex, in either case.
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// emptyTrustPath is what webauthn-lib wrote for a key with no attestation
// before it wrote [].
const emptyTrustPath = `Webauthn\TrustPath\EmptyTrustPath`

// parsePasskeyRecord reads a passkey's public_key as webauthn-lib's
// CredentialRecordDenormalizer: an object with the credential ID, public
// key and user handle in base64 of either kind, a type, a list of
// transports, an attestation type, a trust path, an AAGUID and a whole
// counter, with other UI, the backup flags and whether the key verified the
// user as it has them. False for a record that can't be read: one written
// elsewhere in another format, which nothing can sign in with.
func parsePasskeyRecord(raw string) (passkeyRecord, bool) {
	decoded, err := decodePHPJSON(raw)
	fields, isObject := decoded.(Meta)
	if err != nil || !isObject {
		return passkeyRecord{}, false
	}
	get := func(key string) (any, bool) {
		at := slices.IndexFunc(fields, func(field MetaField) bool { return field.Key == key })
		if at < 0 {
			return nil, false
		}

		return fields[at].Value, true
	}
	text := func(key string) (string, bool) {
		value, _ := get(key)
		s, ok := value.(string)

		return s, ok
	}
	bytes := func(key string) ([]byte, bool) {
		value, ok := text(key)
		if !ok {
			return nil, false
		}

		return webauthn.DecodeAny(value)
	}
	flag := func(key string) (*bool, bool) {
		value, _ := get(key)
		if value == nil {
			return nil, true
		}
		b, ok := value.(bool)

		return &b, ok
	}
	isArray := func(value any) bool {
		_, list := value.([]any)
		_, object := value.(Meta)

		return list || object
	}

	var record passkeyRecord
	var ok [13]bool
	record.credentialID, ok[0] = bytes("publicKeyCredentialId")
	record.publicKey, ok[1] = bytes("credentialPublicKey")
	record.userHandle, ok[2] = bytes("userHandle")
	record.kind, ok[3] = text("type")
	record.transports, ok[4] = get("transports")
	ok[4] = ok[4] && isArray(record.transports)
	record.attestationType, ok[5] = text("attestationType")
	record.aaguid, ok[6] = text("aaguid")
	ok[6] = ok[6] && uuidPattern.MatchString(record.aaguid)
	record.aaguid = strings.ToLower(record.aaguid)
	counter, _ := get("counter")
	record.counter, ok[7] = counter.(int64)
	record.otherUI, _ = get("otherUI")
	ok[8] = record.otherUI == nil || isArray(record.otherUI)
	record.backupEligible, ok[9] = flag("backupEligible")
	record.backupStatus, ok[10] = flag("backupStatus")
	record.uvInitialized, ok[11] = flag("uvInitialized")

	path, _ := get("trustPath")
	switch path := path.(type) {
	case []any:
		record.trustPath, ok[12] = []any{}, len(path) == 0
	case Meta:
		at := slices.IndexFunc(path, func(field MetaField) bool { return field.Key == "x5c" })
		kind := slices.IndexFunc(path, func(field MetaField) bool { return field.Key == "type" && field.Value == emptyTrustPath })
		switch {
		case at >= 0 && isArray(path[at].Value):
			record.trustPath, ok[12] = Meta{{Key: "x5c", Value: path[at].Value}}, true
		case len(path) == 0 || kind >= 0:
			record.trustPath, ok[12] = []any{}, true
		}
	}

	return record, !slices.Contains(ok[:], false)
}

// json is the record as webauthn-lib's normalizer writes it, in its order,
// leaving out what's null, as PHP's json_encode() writes it.
func (p passkeyRecord) json() (string, error) {
	fields := Meta{
		{Key: "publicKeyCredentialId", Value: webauthn.Encode(p.credentialID)},
		{Key: "type", Value: p.kind},
		{Key: "transports", Value: p.transports},
		{Key: "attestationType", Value: p.attestationType},
		{Key: "trustPath", Value: p.trustPath},
		{Key: "aaguid", Value: p.aaguid},
		{Key: "credentialPublicKey", Value: webauthn.Encode(p.publicKey)},
		{Key: "userHandle", Value: webauthn.Encode(p.userHandle)},
		{Key: "counter", Value: p.counter},
	}
	if p.otherUI != nil {
		fields = append(fields, MetaField{Key: "otherUI", Value: p.otherUI})
	}
	for _, flag := range []struct {
		key   string
		value *bool
	}{{"backupEligible", p.backupEligible}, {"backupStatus", p.backupStatus}, {"uvInitialized", p.uvInitialized}} {
		if flag.value != nil {
			fields = append(fields, MetaField{Key: flag.key, Value: *flag.value})
		}
	}

	return phpJSON(fields)
}

// PasskeyRecord is a passkey as keyring_authenticators keeps it in
// public_key: web-auth/webauthn-lib's CredentialRecord JSON, for a key added
// with no attestation. It's for code that adds passkeys without an
// enrollment, such as a contract app's test hooks; Keyring's own enrollment
// (POST /user/authenticators/passkey) writes the same.
type PasskeyRecord struct {
	CredentialID []byte
	// PublicKey is the key as COSE, the form WebAuthn registers it in (see
	// webauthn.ES256Key).
	PublicKey []byte
	// UserHandle is what the key knows its user by (see
	// [Keyring.UserHandle]).
	UserHandle     []byte
	Transports     []string
	Counter        uint32
	UserVerified   bool
	BackupEligible bool
	BackedUp       bool
}

// JSON is the record as the PHP package stores it.
func (p PasskeyRecord) JSON() (string, error) {
	transports := []any{}
	for _, transport := range p.Transports {
		transports = append(transports, transport)
	}

	return passkeyRecord{
		credentialID: p.CredentialID, kind: "public-key", transports: transports, attestationType: "none",
		trustPath: []any{}, aaguid: "00000000-0000-0000-0000-000000000000", publicKey: p.PublicKey,
		userHandle: p.UserHandle, counter: int64(p.Counter),
		backupEligible: &p.BackupEligible, backupStatus: &p.BackedUp, uvInitialized: &p.UserVerified,
	}.json()
}

// UserHandle is the handle a new passkey of the user's is to know them by,
// as the PHP package's Ceremonies::userHandle(): the one their oldest key
// has, so a key added after APP_KEY changed doesn't show up as another
// account in their password manager, or else a keyed hash of their type and
// ID, never the ID itself. Made from the type too, as an authenticator keeps
// one passkey per handle for a site.
func (k *Keyring[U]) UserHandle(ctx context.Context, user *U) ([]byte, error) {
	owner := accountOf(k.config, user)
	keys, err := db.Table("keyring_authenticators").Select("public_key").
		Where("authenticatable_type", "=", owner.kind).
		Where("authenticatable_id", "=", owner.id).
		WhereNotNull("confirmed_at").
		WhereNotNull("public_key").
		OrderBy("created_at").OrderBy("id").
		Get[passkeyRow](ctx)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if key.PublicKey == nil {
			continue
		}
		if record, ok := parsePasskeyRecord(*key.PublicKey); ok && len(record.userHandle) > 0 {
			return record.userHandle, nil
		}
	}

	encrypter, err := crypt.From(ctx)
	if err != nil {
		return nil, err
	}
	appKeys := encrypter.Keys()
	if len(appKeys) == 0 {
		return nil, errors.New("keyring: the application has no key to make user handles with")
	}
	handle, err := keyedHash(appKeys[0], userHandles, owner.kind+":"+strconv.FormatInt(owner.id, 10))

	return []byte(handle), err
}
