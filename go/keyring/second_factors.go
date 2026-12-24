package keyring

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/web"

	"keyringauth.com/go/totp"
)

// Keyring's own second factors, as the PHP package's Totp and RecoveryCodes
// factors check them: an authenticator app's codes (RFC 6238, in the totp
// package), and recovery codes. Both are single use, and what's used is
// spent on the authenticator's row under a lock (consumeAuthenticator), so
// two requests with the same code can't both pass, from one browser or two.
//
// The rows are the PHP package's: an app's secret is its base32 secret,
// and a set of recovery codes' a JSON list of the codes' keyed hashes, each
// encrypted with the application key as PHP's encrypted cast encrypts it
// (crypt.EncryptString, which PHP reads and writes the same). A set can also
// hold bcrypt hashes of codes another package made
// (RecoverySecretForHashes). An app keeps
// the last step it took a code from as meta.last_timestep, and the digest
// it makes codes with as meta.algorithm; a set keeps when a code was last
// used as meta.code_used_at.

// The meta keys the factors keep what they've spent under, as the PHP
// package's.
const (
	lastTimestep   = "last_timestep"
	recoveryUsedAt = "code_used_at"
)

// codeSeparators are what users paste codes with, which the PHP package's
// normalizeCode() strips: runs of whitespace (PCRE's \s, without Unicode)
// and dashes.
var codeSeparators = regexp.MustCompile(`[\t\n\v\f\r -]+`)

// normalizeCode is a code without the spaces and dashes users paste in
// with it, as the PHP package's Factor::normalizeCode().
func normalizeCode(code string) string {
	return codeSeparators.ReplaceAllString(code, "")
}

// maxInput is the longest answer each factor's rules take, in characters,
// as the PHP package's rules() have max: 16 for an authenticator app's
// code, 32 for a code factor's, 64 for any other code, and no limit on a
// password, whose length the password rules look at.
func maxInput(cfg Config, factor string) int {
	switch factor {
	case "password":
		return 0
	case "totp":
		return 16
	}
	if _, sends := cfg.codeSettingsOf(factor); sends {
		return 32
	}

	return 64
}

// validAnswer refuses an answer the factor's rules don't take, as the PHP
// package's VerifyFactor validates it: required, a string, and no longer
// than maxInput.
func validAnswer(cfg Config, factor string, input map[string]any) error {
	if cfg.isWebAuthnFactor(factor) {
		return requiredCredential(input)
	}
	// A link's answer is the provider's callback, with no field of its
	// own, as the PHP package's SingleSignOn::rules() asks for none.
	if factor == "sso" {
		return nil
	}

	field := errorKeyOf(factor)
	if err := requiredString(input, field); err != nil {
		return err
	}

	if limit := maxInput(cfg, factor); limit > 0 && utf8.RuneCountInString(stringField(input, field)) > limit {
		return &web.InputError{Fields: validation.Errors{{Field: field, Messages: []string{
			"The " + field + " field must not be greater than " + strconv.Itoa(limit) + " characters.",
		}}}}
	}

	return nil
}

// verifyTotp checks an authenticator app's code, as the PHP package's
// Totp::verify(): a code for the app's secret, with its digest, from within
// Factors.TotpWindow steps of now and from a later step than the last one
// it took a code from. That step is spent on the row, so the same code, or
// an older one, never works again, from this browser or another.
func verifyTotp[U auth.Authenticatable](k *Keyring[U], r *web.Request, _ *U, _ *attempt, shown authenticator, _ []authenticator, input map[string]any) (*verification, error) {
	code := normalizeCode(stringField(input, "code"))
	now := totp.Timestep(date.Now(r))
	found := func(stored spendable) (int64, bool) {
		if stored.secret == nil {
			return 0, false
		}
		key, ok := totp.Key(*stored.secret)
		if !ok {
			return 0, false
		}
		algorithm, ok := totpAlgorithmOf(stored.meta)
		if !ok {
			return 0, false
		}

		return totp.Match(key, algorithm, code, now, k.config.Factors.TotpWindow, lastStepOf(stored.meta))
	}

	// Checked first against the row as it is, so a wrong code costs no
	// write, then again on the locked row, which another request may have
	// spent the step from since.
	current, err := readSpendable(r, shown.ID)
	if err != nil {
		return nil, err
	}
	if _, ok := found(current); !ok {
		return nil, nil
	}

	used, err := consumeAuthenticator(r, shown.ID, func(stored spendable) (spendable, bool, error) {
		step, ok := found(stored)
		if !ok {
			return stored, false, nil
		}
		meta, err := withMeta(stored.meta, lastTimestep, step)
		stored.meta = &meta

		return stored, err == nil, err
	})
	if err != nil || !used {
		return nil, err
	}

	proof := shown.wouldProve(unixNow(r))

	return &proof, nil
}

// totpAlgorithmOf is the digest an app's codes are made with: the one the
// factor had when the app was set up, kept in its meta, which the app goes
// on using whatever the setting is now. One stored without it is from
// before there was a choice, or from Fortify, and both are SHA-1. One that
// isn't RFC 6238's matches no code.
func totpAlgorithmOf(meta *string) (totp.Algorithm, bool) {
	switch algorithm := metaValue(meta, "algorithm").(type) {
	case nil:
		return totp.SHA1, true
	case string:
		return totp.ParseAlgorithm(algorithm)
	}

	return "", false
}

// lastStepOf is the last step an app took a code from. PHP may have stored
// it as a number or a string; one that can't be read is taken as the
// largest there is, so nothing matches rather than everything.
func lastStepOf(meta *string) int64 {
	if meta == nil {
		return 0
	}

	decoder := json.NewDecoder(strings.NewReader(*meta))
	decoder.UseNumber()
	var decoded map[string]any
	if decoder.Decode(&decoded) != nil {
		return 0
	}

	var text string
	switch step := decoded[lastTimestep].(type) {
	case nil:
		return 0
	case json.Number:
		text = step.String()
	case string:
		text = step
	default:
		return 1<<63 - 1
	}

	if step, err := strconv.ParseInt(text, 10, 64); err == nil {
		return step
	}
	// A float past what an int64 holds, either way, converts to whatever
	// the platform makes of it, so it's taken as unreadable too.
	if step, err := strconv.ParseFloat(text, 64); err == nil && step >= -(1<<63) && step < 1<<63 {
		return int64(step)
	}

	return 1<<63 - 1
}

// verifyRecovery checks a recovery code against the set, as the PHP
// package's RecoveryCodes::verify(), and spends it when it's there, so it
// never works again: its hash, the keyed one under the current application
// key or a previous one, or the bcrypt one it was imported with, is taken
// out of the set, and the set notes when a code
// was used. RecoveryCodeUsed says how many are left. The code proves
// possession even when it was the last, which leaves the set proving
// nothing.
func verifyRecovery[U auth.Authenticatable](_ *Keyring[U], r *web.Request, user *U, _ *attempt, shown authenticator, _ []authenticator, input map[string]any) (*verification, error) {
	// Found on the set as it is, before the row is locked: a wrong code
	// costs no write, and bcrypt is slow. Only the request that still finds
	// it on the locked row, which another may have spent it from since, uses
	// it up.
	current, err := readSpendable(r, shown.ID)
	if err != nil {
		return nil, err
	}
	spent, found, err := findRecoveryHash(r, hashesIn(current.secret), stringField(input, "code"))
	if err != nil || !found {
		return nil, err
	}

	remaining := 0
	used, err := consumeAuthenticator(r, shown.ID, func(stored spendable) (spendable, bool, error) {
		hashes := hashesIn(stored.secret)
		at := slices.Index(hashes, spent)
		if at < 0 {
			return stored, false, nil
		}
		hashes = slices.Delete(hashes, at, at+1)
		remaining = len(hashes)

		secret, err := phpJSON(hashes)
		if err != nil {
			return stored, false, err
		}
		// Kept on the set until a new one takes its place, so the
		// application can keep asking the user to make one.
		meta, err := withMeta(stored.meta, recoveryUsedAt, unixNow(r))
		stored.secret, stored.meta = &secret, &meta

		return stored, err == nil, err
	})
	if err != nil || !used {
		return nil, err
	}

	if err := event.Dispatch(r, RecoveryCodeUsed[U]{User: user, AuthenticatorID: shown.ID, Remaining: remaining}); err != nil {
		return nil, err
	}

	proof := shown.wouldProve(unixNow(r))
	proof.Categories = []string{possession}

	return &proof, nil
}

// findRecoveryHash is the stored hash the code matches, and whether there is
// one, as the PHP package's RecoveryCodes::find(). The quick, keyed hashes
// are compared first, so a code of Keyring's own never waits for the bcrypt
// ones beside it. Those take the code as it was shown, dashes and case
// included.
func findRecoveryHash(ctx context.Context, hashes []string, code string) (string, bool, error) {
	if canonical, ok := canonicalRecoveryCode(code); ok {
		candidates, err := recoveryCandidates(ctx, canonical)
		if err != nil {
			return "", false, err
		}
		for _, stored := range hashes {
			for _, candidate := range candidates {
				if subtle.ConstantTimeCompare([]byte(stored), []byte(candidate)) == 1 {
					return stored, true, nil
				}
			}
		}
	}

	code = strings.TrimSpace(code)
	for _, stored := range hashes {
		if bcryptHash.MatchString(stored) && hash.Check(code, stored) {
			return stored, true, nil
		}
	}

	return "", false, nil
}

// bcryptHash is a whole bcrypt hash, as PHP ($2y$) or another language
// ($2a$, $2b$) writes it.
var bcryptHash = regexp.MustCompile(`\A\$2[aby]\$(0[4-9]|[12]\d|3[01])\$[./A-Za-z0-9]{53}\z`)

// RecoverySecretForHashes is the secret for a set of recovery codes another
// package kept as bcrypt hashes, where nobody has the plain codes anymore,
// as the PHP package's RecoveryCodes::secretForHashes(). Encrypt it with
// crypt.EncryptString, as [RecoveryCodes.Secret]. Each code has to be typed
// as it was shown, dashes and case included, and works once, as any other.
// New codes the user makes replace the set. A hash that's there twice is
// kept once, or its code would work twice. It fails when one isn't a bcrypt
// hash, the only kind Laravel for Go checks.
func RecoverySecretForHashes(hashes []string) (string, error) {
	unique := []string{}
	for _, hashed := range hashes {
		if !bcryptHash.MatchString(hashed) {
			return "", errors.New("keyring: only recovery codes hashed with bcrypt can be imported")
		}
		if !slices.Contains(unique, hashed) {
			unique = append(unique, hashed)
		}
	}

	return phpJSON(unique)
}

// canonicalRecoveryCode is a recovery code as it's hashed, without the
// spaces and dashes it's shown or typed with, as the PHP package's
// RecoveryCodes::canonical(), or false when it's in neither form Keyring
// keeps: its own, 26 base32 characters (128 bits) read the same in either
// case, and Fortify's, 20 letters and digits, left as typed, since told
// apart by case they have 119 bits and lowercased about 102.
func canonicalRecoveryCode(code string) (string, bool) {
	code = normalizeCode(code)

	switch {
	case len(code) == 26 && strings.Trim(strings.ToLower(code), "abcdefghijklmnopqrstuvwxyz234567") == "":
		return strings.ToLower(code), true
	case len(code) == 20 && strings.Trim(code, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") == "":
		return code, true
	}

	return "", false
}

// recoveryCandidates is the code's keyed hash under each of the
// application's keys, the current one first, so a set made before the key
// was rotated (with APP_PREVIOUS_KEYS) still works.
func recoveryCandidates(ctx context.Context, code string) ([]string, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return nil, err
	}

	var candidates []string
	for _, key := range encrypter.Keys() {
		hashed, err := keyedHash(key, "recovery-codes", code)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, hashed)
	}

	return candidates, nil
}

// hashesIn is the hashes a set's secret, decrypted, lists, or none
// when it's empty or isn't a list of them.
func hashesIn(secret *string) []string {
	if secret == nil {
		return nil
	}

	var hashes []string
	if json.Unmarshal([]byte(*secret), &hashes) != nil {
		return nil
	}

	return hashes
}

// recoveryHashes is the hashes a set's stored secret lists, or none
// when it can't be decrypted or read: then it proves nothing.
func recoveryHashes(ctx context.Context, stored *string) []string {
	if stored == nil {
		return nil
	}

	secret, err := crypt.DecryptString(ctx, *stored)
	if err != nil {
		return nil
	}

	return hashesIn(&secret)
}

// RecoveryCodes is a new set of recovery codes: the codes to show the user
// once, and the secret to store for them, encrypted with
// crypt.EncryptString, as keyring_authenticators keeps a set's (factor
// recovery). It never prints the codes or the secret.
type RecoveryCodes struct {
	Codes  []string
	Secret string
}

// String hides the codes and the secret, so neither reaches a log.
func (RecoveryCodes) String() string {
	return "keyring.RecoveryCodes{[redacted]}"
}

// GoString hides them from %#v too.
func (c RecoveryCodes) GoString() string {
	return c.String()
}

// GenerateRecoveryCodes makes a new set of recovery codes, as the PHP
// package's RecoveryCodes::generate(): Factors.RecoveryCodes codes of 128
// random bits each, as OWASP ASVS 5.0.0 (11.5.1) asks of anything that
// mustn't be guessed, written as 26 lowercase base32 characters in groups of
// four with the last two on their own (xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xx).
// The secret is the JSON list of their keyed hashes, made with the current
// application key, which the PHP package reads and writes the same.
// Enrollment (POST /user/authenticators/recovery) shows and stores a set
// for the user.
func (k *Keyring[U]) GenerateRecoveryCodes(ctx context.Context) (RecoveryCodes, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return RecoveryCodes{}, err
	}
	keys := encrypter.Keys()
	if len(keys) == 0 {
		return RecoveryCodes{}, errors.New("keyring: the application has no key to hash recovery codes with")
	}

	set := RecoveryCodes{Codes: make([]string, 0, k.config.Factors.RecoveryCodes)}
	hashes := make([]string, 0, k.config.Factors.RecoveryCodes)
	for range k.config.Factors.RecoveryCodes {
		random := make([]byte, 16)
		// crypto/rand.Read never fails, and panics where it can't read.
		_, _ = rand.Read(random)
		encoded := base32Lower(random)

		var groups []string
		for start := 0; start < len(encoded); start += 4 {
			groups = append(groups, encoded[start:min(start+4, len(encoded))])
		}
		set.Codes = append(set.Codes, strings.Join(groups, "-"))

		hashed, err := keyedHash(keys[0], "recovery-codes", encoded)
		if err != nil {
			return RecoveryCodes{}, err
		}
		hashes = append(hashes, hashed)
	}

	if set.Secret, err = phpJSON(hashes); err != nil {
		return RecoveryCodes{}, err
	}

	return set, nil
}

// base32Lower is RFC 4648 base32 in lowercase, without padding, as the PHP
// package lowercases ParagonIE's Base32::encodeUnpadded().
func base32Lower(random []byte) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz234567"

	var encoded strings.Builder
	var buffer, bits uint32
	for _, b := range random {
		buffer = buffer<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			encoded.WriteByte(alphabet[buffer>>bits&31])
		}
	}
	if bits > 0 {
		encoded.WriteByte(alphabet[buffer<<(5-bits)&31])
	}

	return encoded.String()
}

// spendable is the part of an authenticator's row something single use is
// kept in: its secret, decrypted (nil for none, or one that can't be
// decrypted), and its meta, as stored.
type spendable struct {
	secret *string
	meta   *string
}

// spendableRow is a keyring_authenticators row as readSpendable reads it.
type spendableRow struct {
	Secret *string `db:"secret"`
	Meta   *string `db:"meta"`
}

// readSpendable is the confirmed authenticator's secret and meta as they
// are now, without a lock: the empty spendable when it's gone.
func readSpendable(ctx context.Context, id string) (spendable, error) {
	rows, err := db.Table("keyring_authenticators").Select("secret", "meta").
		Where("id", "=", id).WhereNotNull("confirmed_at").
		Get[spendableRow](ctx)
	if err != nil || len(rows) == 0 {
		return spendable{}, err
	}

	return decrypted(ctx, rows[0]), nil
}

// decrypted is a row's spendable part, its secret decrypted.
func decrypted(ctx context.Context, row spendableRow) spendable {
	found := spendable{meta: row.Meta}
	if row.Secret != nil {
		if secret, err := crypt.DecryptString(ctx, *row.Secret); err == nil {
			found.secret = &secret
		}
	}

	return found
}

// aboutToConsume runs before an authenticator's row is locked to spend
// something on it, so a test can send another request in between.
var aboutToConsume = func(context.Context) {}

// spending runs inside the transaction that spends something on an
// authenticator, once its row is locked and read, so a test can start
// another request on the row while this one holds it.
var spending = func(context.Context) {}

// consumeAuthenticator uses up something single use on a confirmed
// authenticator, as the PHP package's Factor::consume() does under its
// RowLock: spend gets the row as it stands now, and returns it as it's to
// be stored, or false when there's nothing to spend. Two requests with the
// same code can't both pass. The row is stored with the new meta, the new
// secret (encrypted again only when it changed, so a secret is never
// rewritten for nothing) and last_used_at, as the PHP package's consume()
// and markAsUsed() leave it (holdAuthenticator).
func consumeAuthenticator(ctx context.Context, id string, spend func(spendable) (spendable, bool, error)) (bool, error) {
	return holdAuthenticator(ctx, id, []string{"secret", "meta"}, func(ctx context.Context, row spendableRow) (db.Values, bool, error) {
		before := decrypted(ctx, row)
		after, ok, err := spend(before)
		if err != nil || !ok {
			return nil, false, err
		}

		values := db.Values{"meta": after.meta}
		if after.secret != nil && (before.secret == nil || *after.secret != *before.secret) {
			encrypted, err := crypt.EncryptString(ctx, *after.secret)
			if err != nil {
				return nil, false, err
			}
			values["secret"] = encrypted
		}

		return values, true, nil
	})
}

// holdAuthenticator changes a confirmed authenticator under its row's lock,
// as the PHP package's Factor::consume() does under its RowLock: use gets
// the columns named as they stand now, read into T, and returns what to
// store, or false to store nothing. What it stores is written with
// last_used_at and updated_at, as consume() and markAsUsed() leave them.
//
// The first statement writes the row, as the Rust crate's consume does, so
// it holds the row's lock until the transaction ends (the database's write
// lock on SQLite, where FOR UPDATE does nothing), and the read after it
// sees whatever another request wrote first; on PostgreSQL and MySQL it
// waits for the PHP package's lockForUpdate() as that waits for it.
// Whether the row is there is the read's to say, not the write's count of
// rows, which MySQL gives as 0 for a write that changes nothing.
func holdAuthenticator[T any](ctx context.Context, id string, columns []string, use func(ctx context.Context, row T) (db.Values, bool, error)) (bool, error) {
	aboutToConsume(ctx)

	return db.TransactionValue(ctx, func(ctx context.Context) (bool, error) {
		if _, err := db.Exec(ctx, "update keyring_authenticators set updated_at = updated_at where id = ? and confirmed_at is not null", id); err != nil {
			return false, err
		}

		// Locked as it's read, as the PHP package's lockForUpdate() read:
		// the write above holds the row, but on MySQL a plain read inside a
		// transaction at REPEATABLE READ could still be served from the
		// snapshot taken before another request spent the code, so both
		// would spend it. A locking read sees the latest row. SQLite has no
		// FOR UPDATE, and needs none behind its write lock.
		rows, err := db.Table("keyring_authenticators").Select(columns...).
			Where("id", "=", id).WhereNotNull("confirmed_at").
			LockForUpdate().
			Get[T](ctx)
		if err != nil || len(rows) == 0 {
			return false, err
		}

		spending(ctx)

		values, ok, err := use(ctx, rows[0])
		if err != nil || !ok {
			return false, err
		}

		now := storedNow(ctx)
		values["last_used_at"], values["updated_at"] = now, now
		if _, err := db.Table("keyring_authenticators").Where("id", "=", id).Update(ctx, values); err != nil {
			return false, fmt.Errorf("keyring: couldn't spend a proof on authenticator %s: %w", id, err)
		}

		return true, nil
	})
}

// withMeta is an authenticator's meta with key set to value, as the PHP
// package's withMeta() and Eloquent's array cast write it: the keys it had
// in the order they were, a key it already had keeping its place with the
// new value, and a new key last, as json_encode() writes a PHP array.
// Meta that isn't a JSON object starts afresh, as PHP's null does.
func withMeta(meta *string, key string, value any) (string, error) {
	var fields Meta
	if meta != nil {
		if decoded, err := decodePHPJSON(*meta); err == nil {
			if object, ok := decoded.(Meta); ok {
				fields = object
			}
		}
	}

	return phpJSON(append(fields, MetaField{Key: key, Value: value}))
}
