package keyring

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/mail"
	"go.laravel.com/str"
	"go.laravel.com/web"
)

// Factors that send the user a one-time code when they ask for one: an
// emailed code ([Factors.EmailCodes]) and the application's own, such as a
// text message ([Keyring.AddCodeFactor]), as the PHP package's CodeFactor,
// EmailCode, SendsCodes and SentCodes have them. The rules are the same
// for every one: random codes, a short expiry, single use, a limited number
// of wrong guesses, a new code that replaces the last, and codes kept only
// as keyed hashes and never logged.
//
// What a code factor sent is kept on the server, in the cache the rate
// limits use, never in the session: where the browser holds the session, it
// could send back an earlier copy, and a code kept there would come back
// unused, with its guesses, after a newer one had replaced it. There's one
// code per owner, whichever copy of the session asks. An owner is a pending
// sign in or step-up (by the attempt's ID, which every copy of the session
// shares), or a user's enrollment of the factor.
//
// The keys and values are the PHP package's: keyring:sent:{sha1} holds the
// code as JSON ({"hash", "expires_at", "for"}), keyring:spent:{sha1} marks
// one used, and keyring:guesses:{sha1} counts the wrong guesses as
// Laravel's rate limiter does. Each cache keeps its values its own way, so
// a code one implementation sent is only checked by the other where they
// share a cache store that both read.

// The bounds a code factor's codes are held to, as the PHP package's
// CodeFactor: at least six digits, about 20 bits, the least OWASP ASVS
// 5.0.0 (6.5.4) accepts, and ten minutes at most (6.5.5).
const (
	ShortestCode    = 6
	LongestCodeLife = 10 * time.Minute
)

// longestCode is the most digits Keyring makes a code of, carried from
// the Rust crate's cap and the PHP package's random_int(0, 10 ** length -
// 1), whose bound has to be a PHP int: 10 ** 19 is past PHP_INT_MAX. Go
// makes its codes with math/big and could go further; the cap keeps a code
// factor that works here working in the other ports.
const longestCode = 18

// oneTimeCodes is the purpose the codes' keyed hashes are made for, as the
// PHP package's KeyedHash::ONE_TIME_CODES.
const oneTimeCodes = "one-time-codes"

// enrollmentTooManyCodes is what an enrollment that ran out of guesses is
// refused with, as the PHP package's enrollment_too_many_codes.
const enrollmentTooManyCodes = "Too many wrong codes. Please try again in 15 minutes."

func init() {
	statusMessages["code-sent"] = "We sent you a new code."
}

// EmailCodes are the settings of emailed codes, a step at sign in after
// the password, as the PHP package's EmailCode::asExtraStep(): a code
// emailed to the user's own address when they ask for one. Whoever controls
// the inbox can reset the password too, so for a user with nothing else
// beside their password the inbox is the whole account, and NIST SP
// 800-63B-4 doesn't take email as an authenticator at any level: a code is
// a step that proves the address, never a factor, so it doesn't raise the
// session's assurance level, and an account whose only other step it is
// hasn't got a second factor. Turn them on with [EmailCodesAsExtraStep],
// or with [EmailCodesAsSignIn] to have them sign users in.
type EmailCodes struct {
	// Length is how many digits each code has: 8, and at least 6.
	Length int
	// ExpireAfter is how long a code works: 10 minutes, the longest
	// Keyring takes, and a second at least.
	ExpireAfter time.Duration
	// MaxGuesses is how many wrong codes a sign in, step-up or enrollment
	// gets, however many codes it's sent: 5.
	MaxGuesses int
	// Mail builds the email a code goes out in the application's own way,
	// given the code. Nil is Keyring's own ([VerificationCode] is a
	// mail.Mailable). Don't set a recipient: Keyring addresses it to the
	// user.
	Mail func(ctx context.Context, code VerificationCode) mail.Mailable
	// Link puts a "Sign in" button beside the code in the sign-in email,
	// as the PHP package's EmailCode::withLink(): off unless set (see
	// [EmailCodes.WithLink]). Pressed in the browser that's signing in,
	// it does what typing the code would. Opened anywhere else, its page
	// asks for the code from the email to be typed where the sign in
	// started, and shows no code. Step-up and enrollment emails carry the
	// code alone. See sign_in_links.go.
	Link bool
	// SignIn has the codes sign users in, in place of the password, as the
	// PHP package's EmailCode::asSignIn(), rather than being a step after
	// it: see [EmailCodesAsSignIn].
	SignIn bool
}

// WithLink is the settings with the sign-in link on ([EmailCodes.Link]),
// a copy, leaving the receiver as it was. On nil (emailed codes off) it is
// nil, so the codes stay off:
//
//	cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep().WithLink()
func (e *EmailCodes) WithLink() *EmailCodes {
	if e == nil {
		return nil
	}
	with := *e
	with.Link = true

	return &with
}

// EmailCodesAsExtraStep turns emailed codes on as a step at sign in,
// knowing a password and a code is still AAL1, as the PHP package's
// EmailCode::asExtraStep(): eight digits, good for ten minutes and five
// wrong guesses, unless the fields say otherwise.
//
//	cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()
func EmailCodesAsExtraStep() *EmailCodes {
	return &EmailCodes{Length: 8, ExpireAfter: LongestCodeLife, MaxGuesses: 5}
}

// EmailCodesAsSignIn turns emailed codes on as a way to sign in, as the
// PHP package's EmailCode::asSignIn(): eight digits, good for ten minutes
// and five wrong guesses, unless the fields say otherwise. Every user can
// ask for a code at POST /login/email-code/send and type it at POST
// /login/email-code, and the confirm page offers one too. Nobody adds or
// removes it: it's every user's, and goes to the address their account
// has.
//
// NIST SP 800-63B-4 doesn't take email as an authenticator at any level
// (Sec. 3.1.3.1), so a code is never a factor: it proves the address.
// Alone it's AAL1, standing in for the password the inbox could reset
// anyway; beside a second factor only that factor counts, so a code and an
// authenticator app are still AAL1, and a code and a passkey that verified
// the user are AAL2 through the passkey. With password resets off it's a
// new way in, which an application turning it on accepts. A policy can
// still ask for a second factor after it.
//
//	cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn().WithLink()
func EmailCodesAsSignIn() *EmailCodes {
	return &EmailCodes{Length: 8, ExpireAfter: LongestCodeLife, MaxGuesses: 5, SignIn: true}
}

// CodeFactor is a code factor of the application's own, as a PHP
// CodeFactor subclass is, given to Keyring with [Keyring.AddCodeFactor]:
// a code sent by text message to a number given when it's added, say.
// Eight digits, good for ten minutes and five wrong guesses, something the
// user has, and any number of them per user, unless the fields say
// otherwise. Register refuses codes shorter than six digits or that last
// longer than ten minutes.
type CodeFactor[U any] struct {
	// Key is the factor's name, as the routes take it
	// (/login/challenge/{key}) and keyring_authenticators keeps it:
	// lowercase letters, digits and dashes, and none of Keyring's own.
	Key string
	// DefaultName is what a new one is called unless the user names it,
	// such as "Text message".
	DefaultName string
	// Sender sends its codes. It may also make what a new one is saved
	// with, from the form that began adding it ([MakesCodeAuthenticators]).
	Sender SendsCodes[U]
	// Length is how many digits each code has: zero is 8.
	Length int
	// ExpireAfter is how long a code works: zero is ten minutes.
	ExpireAfter time.Duration
	// MaxGuesses is how many wrong codes a sign in, step-up or enrollment
	// gets: zero is 5.
	MaxGuesses int
	// SentToAnAddress says its codes go to an address a password alone can
	// read, as an email does: it proves the address rather than something
	// the user has, so it's a step at sign in and never a factor, as a PHP
	// CodeFactor whose categories() are [Category::Address]. Unlike an
	// emailed code it goes wherever whoever added it said, so it's guarded
	// as a factor is: adding it takes the password where a first second
	// factor would, and one added without it isn't asked for until it's
	// established.
	SentToAnAddress bool
	// OnePerUser gives a user one at most, a new one replacing the old, as
	// the PHP package's multiple() returning false.
	OnePerUser bool
}

// SendsCodes sends the codes of a code factor of the application's own, as
// the PHP package's CodeFactor::deliver().
type SendsCodes[U any] interface {
	// Deliver sends the code to the user, through the sign-in method it's
	// for: by text message to the number in its secret, say. Never log
	// the code. An error fails the request, and the code that was kept
	// stays the one to type.
	Deliver(ctx context.Context, user *U, to CodeRecipient, code string) error
}

// SendsCodesFor is what a code factor's [SendsCodes] may also do: send a
// sign in's or step-up's code with something that needs the attempt, such
// as a link to it, as the PHP package's CodeFactor::deliverFor(). When the
// sender has it, those codes go out through DeliverFor, and Deliver sends
// only the codes that confirm adding a sign-in method.
type SendsCodesFor[U any] interface {
	DeliverFor(ctx context.Context, attempt CodeAttempt, user *U, to CodeRecipient, code string) error
}

// CodeAttempt is the sign in or step-up a code is sent for, as
// [SendsCodesFor] gets it.
type CodeAttempt struct {
	// ID is the attempt's ID: 40 random characters, which every copy of
	// the session that holds it shares.
	ID string
	// Purpose is [PurposeLogin] for a sign in, or [PurposeConfirm] for a
	// step-up.
	Purpose string
	// ExpiresAt is when the attempt ends.
	ExpiresAt time.Time
}

// MakesCodeAuthenticators is what a code factor's [SendsCodes] may also do:
// make the sign-in method a new enrollment will save, from the form that
// began it, as the PHP package's CodeFactor::newAuthenticator(): collect a
// phone number into Secret (encrypted as it's stored) or Meta, and refuse
// one that isn't valid with a *web.InputError. Keyring doesn't validate it.
// Without it, a new one has the name the user gave or the factor's default.
type MakesCodeAuthenticators[U any] interface {
	NewAuthenticator(ctx context.Context, user *U, input map[string]any) (NewCodeAuthenticator, error)
}

// NewCodeAuthenticator is what a new sign-in method of a code factor is
// saved with once its enrollment is confirmed.
type NewCodeAuthenticator struct {
	// Name is its name, or "" for the one the user gave, else the
	// factor's default.
	Name string
	// Secret is kept encrypted, as a sign-in method's secret is.
	Secret *string
	Meta   Meta
}

// String hides the secret and meta, which may hold a phone number.
func (a NewCodeAuthenticator) String() string {
	return "keyring.NewCodeAuthenticator{Name: " + strconv.Quote(a.Name) + ", [redacted]}"
}

// GoString hides them from %#v too.
func (a NewCodeAuthenticator) GoString() string {
	return a.String()
}

// CodeRecipient is the sign-in method a code is going to, as a code
// factor's [SendsCodes] gets it.
type CodeRecipient struct {
	// ID is the sign-in method's ID, or "" while it's being added.
	ID   string
	Name string
	// Secret is its secret, decrypted, such as the number the enrollment
	// collected, or nil.
	Secret *string
	Meta   Meta
	// Enrolling is whether the code confirms adding it.
	Enrolling bool
	// ExpiresIn is how long the code works.
	ExpiresIn time.Duration
}

// String hides the secret and meta, which may hold a phone number.
func (c CodeRecipient) String() string {
	return "keyring.CodeRecipient{ID: " + strconv.Quote(c.ID) + ", Name: " + strconv.Quote(c.Name) + ", [redacted]}"
}

// GoString hides them from %#v too.
func (c CodeRecipient) GoString() string {
	return c.String()
}

// AddCodeFactor gives Keyring a code factor of the application's own, as
// the PHP package's Keyring::factors() takes a CodeFactor subclass. Users
// add it with POST /user/authenticators/{key}, ask for a code at the
// challenge and confirm pages with POST .../{key}/send, and answer it
// there. Register refuses one that's misconfigured.
func (k *Keyring[U]) AddCodeFactor(factor CodeFactor[U]) *Keyring[U] {
	k.codeFactors = append(k.codeFactors, factor)

	return k
}

// codeSettings are how a code factor makes its codes and what they prove,
// as the config keeps them for the emailed one and each of the
// application's own.
type codeSettings struct {
	key         string
	defaultName string
	length      int
	ttl         time.Duration
	maxGuesses  int
	// categories are what an answer proves: possession, or address for
	// one sent to an address a password alone can read.
	categories []string
	// multiple is whether a user may have more than one.
	multiple bool
}

// settings are the factor's settings, its zeros the defaults.
func (f CodeFactor[U]) settings() codeSettings {
	categories := []string{possession}
	if f.SentToAnAddress {
		categories = []string{address}
	}

	return codeSettings{
		key:         f.Key,
		defaultName: f.DefaultName,
		length:      cmp.Or(f.Length, 8),
		ttl:         cmp.Or(f.ExpireAfter, LongestCodeLife),
		maxGuesses:  cmp.Or(f.MaxGuesses, 5),
		categories:  categories,
		multiple:    !f.OnePerUser,
	}
}

// emailCodeSettings are emailed codes' settings: a step that proves the
// address, one per user, called Email. Signing users in, it's still proof
// of the address and never a factor (verification.SignsIn).
func emailCodeSettings(email EmailCodes) codeSettings {
	return codeSettings{
		key:         "email-code",
		defaultName: "Email",
		length:      email.Length,
		ttl:         email.ExpireAfter,
		maxGuesses:  email.MaxGuesses,
		categories:  []string{address},
		multiple:    false,
	}
}

// codeSettingsOf are the settings of a code factor this application has,
// or false for any other factor.
func (c Config) codeSettingsOf(factor string) (codeSettings, bool) {
	if factor == "email-code" {
		if c.Factors.EmailCodes == nil {
			return codeSettings{}, false
		}

		return emailCodeSettings(*c.Factors.EmailCodes), true
	}

	for _, settings := range c.codeFactors {
		if settings.key == factor {
			return settings, true
		}
	}

	return codeSettings{}, false
}

// codeFactorKeys are the keys of the code factors the application has, the
// emailed one first.
func (c Config) codeFactorKeys() []string {
	var keys []string
	if c.Factors.EmailCodes != nil {
		keys = append(keys, "email-code")
	}
	for _, settings := range c.codeFactors {
		keys = append(keys, settings.key)
	}

	return keys
}

// categoriesOf is what an answer for the factor proves, and false for a
// factor this application doesn't have: one Keyring for Go can't check
// yet, passkeys or security keys turned off, or a code factor it wasn't given.
func (c Config) categoriesOf(factor string) ([]string, bool) {
	if _, _, ok := c.webAuthnProfile(factor); ok {
		return []string{possession, inherence}, true
	}
	if settings, ok := c.codeSettingsOf(factor); ok {
		return settings.categories, true
	}
	if settings, ok := c.primarySettingsOf(factor); ok {
		return settings.categories, true
	}
	if factor == "passkey" && !c.Factors.Passkeys || factor == "security-key" && c.WebAuthn.SecurityKeys == nil || factor == "sso" && !c.Factors.SingleSignOn {
		return factorCategories[factor], false
	}
	categories, ok := factorCategories[factor]

	return categories, ok
}

// multiple reports whether a user may have more than one of the factor,
// as the PHP package's multiple(): every factor but recovery codes and a
// code factor that says otherwise, an emailed code among them.
func (c Config) multiple(factor string) bool {
	if factor == "recovery" {
		return false
	}
	if settings, ok := c.codeSettingsOf(factor); ok {
		return settings.multiple
	}

	return true
}

// ownKeys are the keys of the PHP package's own factors and the challenge's
// routes, which neither a code factor nor a primary factor of the
// application's own can have.
var ownKeys = []string{"password", "passkey", "totp", "recovery", "email-code", "sso", "security-key", "challenge"}

// check refuses code factors that can't work, so a mistake stops the
// application at startup rather than at someone's sign in, as the PHP
// package's ensureCodesAreSafe() refuses them as the factor is registered.
func (s codeSettings) check() []string {
	var problems []string
	if s.length < ShortestCode {
		problems = append(problems, fmt.Sprintf("the [%s] factor sends %d digit codes. Keyring refuses codes shorter than %d digits: fewer are too easy to guess (OWASP ASVS 5.0.0, 6.5.4)", s.key, s.length, ShortestCode))
	}
	if s.length > longestCode {
		problems = append(problems, fmt.Sprintf("the [%s] factor sends %d digit codes. Keyring makes codes of at most %d digits", s.key, s.length, longestCode))
	}
	if s.ttl < time.Second || s.ttl > LongestCodeLife {
		problems = append(problems, fmt.Sprintf("the [%s] factor keeps its codes for %s. Keyring refuses a code that lasts longer than %s, or no time at all: a sent code has ten minutes at most (OWASP ASVS 5.0.0, 6.5.5)", s.key, s.ttl, LongestCodeLife))
	}
	if s.maxGuesses < 1 {
		problems = append(problems, fmt.Sprintf("the [%s] factor allows no wrong guesses, so no code could ever be typed", s.key))
	}

	return problems
}

// checkCodeFactors refuses the application's code factors where one can't
// work: a key a route can't name, or that's one of Keyring's own, a key
// given twice, no sender, or codes that aren't safe; and emailed codes
// that aren't safe. Both need Limits.Codes, and an emailed code its email.
func checkCodeFactors[U any](cfg Config, factors []CodeFactor[U]) error {
	var problems []string
	if cfg.Factors.EmailCodes != nil {
		problems = append(problems, emailCodeSettings(*cfg.Factors.EmailCodes).check()...)
		if slices.Contains(cfg.Notifications.Off, "verification_code") {
			problems = append(problems, "emailed codes are on, but Notifications.Off has \"verification_code\", the email the codes go out in: take it out, or turn Factors.EmailCodes off")
		}
	}

	seen := map[string]bool{}
	for _, factor := range factors {
		key := factor.Key
		valid := key != "" && strings.Trim(key, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
		switch {
		case !valid:
			problems = append(problems, fmt.Sprintf("a code factor's key is lowercase letters, digits and dashes, as a route names it, which %q isn't", key))
		case slices.Contains(ownKeys, key) || cfg.isWebAuthnFactor(key):
			problems = append(problems, fmt.Sprintf("the code factor %q has the key of one of Keyring's own factors or routes, or of a WebAuthn key factor: give it a key of its own", key))
		case seen[key]:
			problems = append(problems, fmt.Sprintf("the code factor %q was given to Keyring twice", key))
		}
		seen[key] = true
		if factor.Sender == nil {
			problems = append(problems, fmt.Sprintf("the code factor %q has no Sender to send its codes", key))
		}
		if strings.TrimSpace(factor.DefaultName) == "" {
			problems = append(problems, fmt.Sprintf("the code factor %q has no DefaultName for a new one the user doesn't name", key))
		}
		problems = append(problems, factor.settings().check()...)
	}

	if (cfg.Factors.EmailCodes != nil || len(factors) > 0) && cfg.Limits.Codes < 1 {
		problems = append(problems, fmt.Sprintf("Limits.Codes is %d, which would refuse every code: set how many an account is sent for one factor every Limits.CodesPer, such as 3", cfg.Limits.Codes))
	}
	if (cfg.Factors.EmailCodes != nil || len(factors) > 0) && cfg.Limits.CodesPer < time.Second {
		problems = append(problems, fmt.Sprintf("Limits.CodesPer is %s, which would count no codes: set how long Limits.Codes counts over, such as 10 minutes", cfg.Limits.CodesPer))
	}

	if len(problems) == 0 {
		return nil
	}
	slices.Sort(problems)

	return errors.New("keyring: " + strings.Join(problems, "; "))
}

// issuedCode is a code as it's kept: its keyed hash, when it expires (Unix
// seconds), and what it was sent for (an authenticator's ID, or an
// enrollment's reference), as the PHP package's CodeFactor::issue(), in
// its key order.
type issuedCode struct {
	Hash      string  `json:"hash"`
	ExpiresAt int64   `json:"expires_at"`
	For       *string `json:"for"`
}

// sentFor reports whether it was sent for what's named.
func (c *issuedCode) sentFor(what string) bool {
	return c != nil && c.For != nil && what != "" && *c.For == what
}

// secondsLeft is how long it has, a second at least.
func (c issuedCode) secondsLeft(ctx context.Context) int64 {
	return max(c.ExpiresAt-unixNow(ctx), 1)
}

// codeKey is where the cache keeps what the owner's codes left behind:
// short and of one length, whatever the owner, as some stores cap a key's
// length.
func codeKey(kind, owner string) string {
	sum := sha1.Sum([]byte(owner))

	return "keyring:" + kind + ":" + hex.EncodeToString(sum[:])
}

// currentCode is the code waiting to be typed for the owner, unless it has
// expired, as the PHP package's SentCodes::current(): one that can't be
// read is no code.
func currentCode(ctx context.Context, owner string) (*issuedCode, error) {
	stored, found, err := cache.Get[string](ctx, codeKey("sent", owner))
	if err != nil || !found {
		return nil, err
	}

	var issued issuedCode
	if json.Unmarshal([]byte(stored), &issued) != nil || issued.Hash == "" || issued.ExpiresAt < unixNow(ctx) {
		return nil, nil
	}

	return &issued, nil
}

// replaceCode keeps a newly sent code in place of the owner's last, which
// stops working: a second longer than the code lasts, so it's the code's
// own expiry that ends it, as the PHP package's SentCodes::replace().
func replaceCode(ctx context.Context, owner string, issued issuedCode) error {
	encoded, err := phpJSON(Meta{{"hash", issued.Hash}, {"expires_at", issued.ExpiresAt}, {"for", issued.For}})
	if err != nil {
		return err
	}

	return cache.Put(ctx, codeKey("sent", owner), encoded, time.Duration(issued.secondsLeft(ctx)+1)*time.Second)
}

// forgetCode forgets the owner's code.
func forgetCode(ctx context.Context, owner string) error {
	return cache.Forget(ctx, codeKey("sent", owner))
}

// spendCode uses the code up, as the PHP package's SentCodes::spend(): only
// one request is told it may, as cache.Add writes only where nothing is,
// so of two that bring the same code together, one finds it used.
func spendCode(ctx context.Context, owner string, issued issuedCode) (bool, error) {
	spent, err := cache.Add(ctx, codeKey("spent", owner+"|"+issued.Hash+"|"+strconv.FormatInt(issued.ExpiresAt, 10)), true, time.Duration(issued.secondsLeft(ctx)+1)*time.Second)
	if err != nil {
		return false, err
	}

	return spent, forgetCode(ctx, owner)
}

// guessesAt is the wrong guesses made at the owner's codes so far, across
// every code sent.
func guessesAt(ctx context.Context, owner string) (int64, error) {
	return attemptsAt(ctx, codeKey("guesses", owner))
}

// guessed counts a wrong guess, remembered for the given seconds from the
// first one, and returns the count.
func guessed(ctx context.Context, owner string, seconds int64) (int64, error) {
	return hit(ctx, codeKey("guesses", owner), time.Duration(max(seconds, 1))*time.Second)
}

// attemptCodes is where a pending sign in or step-up keeps its code and its
// guesses: by the attempt's ID, which every copy of the session that holds
// it shares.
func attemptCodes(factor, attempt string) string {
	return "attempt|" + factor + "|" + attempt
}

// enrollmentCodes is where a user's enrollment of the factor keeps its code
// and its guesses: by user (type:ID), so starting again, in this session or
// an earlier copy of it, finds the same count and replaces the same code.
func enrollmentCodes(factor, owner string) string {
	return "enrollment|" + factor + "|" + owner
}

// generateCode is a random code of length digits, zeros kept at the front,
// every code as likely as any other.
func generateCode(length int) string {
	ceiling := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(length)), nil)
	// crypto/rand.Int never fails with crypto/rand.Reader, and panics
	// where it can't read.
	value, _ := rand.Int(rand.Reader, ceiling)

	digits := value.String()

	return strings.Repeat("0", length-len(digits)) + digits
}

// codeHash is the code's keyed hash, made with the current application
// key, as the PHP package's CodeFactor::hash(): the factor's key and the
// code.
func codeHash(ctx context.Context, factor, code string) (string, error) {
	encrypter, err := crypt.From(ctx)
	if err != nil {
		return "", err
	}
	keys := encrypter.Keys()
	if len(keys) == 0 {
		return "", errors.New("keyring: the application has no key to hash codes with")
	}

	return keyedHash(keys[0], oneTimeCodes, factor+"|"+code)
}

// issueCode is what's kept of a code just made, sent for what's named.
func issueCode(ctx context.Context, settings codeSettings, code, sentFor string) (issuedCode, error) {
	hashed, err := codeHash(ctx, settings.key, code)
	if err != nil {
		return issuedCode{}, err
	}

	return issuedCode{Hash: hashed, ExpiresAt: unixNow(ctx) + seconds(settings.ttl), For: &sentFor}, nil
}

// checkCode checks a guess at the code sent for the owner, as the PHP
// package's CodeFactor::check(): whether it's right, and the wrong guesses
// so far. A right one is used up here, on the server, so it can't be typed
// a second time whatever the session says. One that has run out of guesses
// is dropped. The guesses are counted apart from the code, as the count has
// to outlive it: a code can expire or be replaced, and the count carries
// on for the given seconds from the first wrong guess. Without a code sent
// for it, a guess isn't counted.
func checkCode(ctx context.Context, owner string, sent *issuedCode, code string, seconds int64, settings codeSettings) (bool, int64, error) {
	guesses, err := guessesAt(ctx, owner)
	if err != nil || sent == nil || guesses >= int64(settings.maxGuesses) {
		return false, guesses, err
	}

	guess, err := codeHash(ctx, settings.key, normalizeCode(code))
	if err != nil {
		return false, guesses, err
	}
	if subtle.ConstantTimeCompare([]byte(sent.Hash), []byte(guess)) == 1 {
		spent, err := spendCode(ctx, owner, *sent)

		return spent, guesses, err
	}

	if guesses, err = guessed(ctx, owner, seconds); err != nil {
		return false, guesses, err
	}
	if guesses >= int64(settings.maxGuesses) {
		return false, guesses, forgetCode(ctx, owner)
	}

	return false, guesses, nil
}

// sending counts a code about to be sent, and refuses it with a 429 on code
// once its bucket has been sent Limits.Codes for the factor in
// Limits.CodesPer, as the PHP package's Throttle::sending(). Counted per
// account, not per sign in, so starting again doesn't buy more, in one of
// three buckets: signed-in requests (step-ups and enrollments) share
// |signed-in, whichever browser they come from; sign ins from a browser
// that can show it finished a sign in to the account since its browsers
// were last forgotten share |known; and every other sign in shares the
// account's own. Someone who knows the password but can't read the inbox
// has no such browser, so their sign ins can't use up the owner's codes.
// It's one |known bucket rather than one a browser: whoever can sign in
// can make as many as they like. Counted first and refused past the limit,
// so two requests at once can't both find room for the last code.
func (k *Keyring[U]) sending(r *web.Request, factor string, owner account, signedIn bool) error {
	bucket := ""
	switch {
	case signedIn:
		bucket = "|signed-in"
	default:
		known, err := k.signedInBefore(r, owner)
		if err != nil {
			return err
		}
		if known {
			bucket = "|known"
		}
	}

	sum := sha1.Sum([]byte(factor + "|" + owner.key() + bucket))
	key := "keyring-send:" + hex.EncodeToString(sum[:])
	sent, err := hit(r, key, k.config.Limits.CodesPer)
	if err != nil {
		return err
	}
	if sent <= int64(k.config.Limits.Codes) {
		return nil
	}

	wait, err := availableIn(r, key)
	if err != nil {
		return err
	}

	return throttledOn(r, "code", ReasonThrottled, countdownMessage(wait))
}

// signedInBefore reports whether the browser can show it finished a sign in
// to the account since its browsers were last forgotten, as the PHP
// package's Throttle::signedInBefore(): a known device, or with devices
// off, the proof a finished sign in gave the browser (rememberBrowser).
func (k *Keyring[U]) signedInBefore(r *web.Request, owner account) (bool, error) {
	if k.config.Features.Devices {
		return k.knownBrowser(r, &owner)
	}

	since, err := knownSince(r, owner.key())
	if err != nil {
		return false, err
	}

	name := cookieName(config.From(r), "", browserCookie)
	value := r.CookieValue(name)
	if value == "" {
		value = earlierCookie(r, name)
	}
	if value == "" {
		return false, nil
	}
	decrypted, err := crypt.DecryptString(r, value)
	if err != nil {
		return false, nil
	}

	var proof struct {
		Account *string `json:"account"`
		At      any     `json:"at"`
	}
	if json.Unmarshal([]byte(decrypted), &proof) != nil || proof.Account == nil || *proof.Account != owner.key() {
		return false, nil
	}
	// An integer, as the PHP package's is_int() asks.
	at, ok := proof.At.(float64)
	if !ok || at != float64(int64(at)) {
		return false, nil
	}

	return since == 0 || int64(at) > since, nil
}

// codeChallenge is what the challenge page gets for a code factor, as the
// PHP package's CodeFactor::challenge(): how many digits, whether a code
// was sent for the attempt, and until when it works.
func codeChallenge(ctx context.Context, settings codeSettings, current attempt) (ordered, error) {
	issued, err := currentCode(ctx, attemptCodes(settings.key, current.ID))
	if err != nil {
		return nil, err
	}

	var expires any
	if issued != nil {
		expires = iso8601(issued.ExpiresAt)
	}

	return ordered{{"length", settings.length}, {"sent", issued != nil}, {"expiresAt", expires}}, nil
}

// deliverCode sends the code: an emailed one to the user's address, any
// other through its factor's sender, as the PHP package's
// CodeFactor::deliver(). Every code an enrollment sends goes out here.
func (k *Keyring[U]) deliverCode(ctx context.Context, user *U, settings codeSettings, to CodeRecipient, code string) error {
	if settings.key != "email-code" {
		for _, factor := range k.codeFactors {
			if factor.Key == settings.key {
				return factor.Sender.Deliver(ctx, user, to, code)
			}
		}

		return fmt.Errorf("keyring: there's no sender for the %s factor", settings.key)
	}

	return k.emailCode(ctx, user, to, code, "", false)
}

// deliverCodeFor sends the code for a sign in or step-up, as the PHP
// package's CodeFactor::deliverFor(): through deliverCode, unless the
// factor sends something that needs the attempt. An emailed code with
// [EmailCodes.Link] on goes out with a link to the sign in it was sent
// for (a step-up's carries the code alone), and a code factor of the
// application's own whose sender has [SendsCodesFor] goes out through it.
func (k *Keyring[U]) deliverCodeFor(ctx context.Context, user *U, settings codeSettings, current attempt, to CodeRecipient, code string) error {
	if settings.key == "email-code" {
		if !k.config.Factors.EmailCodes.Link || current.Purpose != purposeLogin {
			return k.deliverCode(ctx, user, settings, to, code)
		}

		link, err := k.signInLink(ctx, current, code)
		if err != nil {
			return err
		}

		return k.emailCode(ctx, user, to, code, link, false)
	}

	for _, factor := range k.codeFactors {
		if sender, ok := factor.Sender.(SendsCodesFor[U]); ok && factor.Key == settings.key {
			attempt := CodeAttempt{ID: current.ID, Purpose: current.Purpose, ExpiresAt: time.Unix(current.ExpiresAt, 0).UTC()}

			return sender.DeliverFor(ctx, attempt, user, to, code)
		}
	}

	return k.deliverCode(ctx, user, settings, to, code)
}

// emailCode emails the code to the user's address, in [VerificationCode]
// or the application's own email (EmailCodes.Mail), with the sign-in link
// when there's one. signingIn is true for a code that signs in on its own
// ([EmailCodesAsSignIn]).
func (k *Keyring[U]) emailCode(ctx context.Context, user *U, to CodeRecipient, code, link string, signingIn bool) error {
	// As the PHP package's mail channel: a user with no address is sent
	// nothing.
	recipient := recipientOf(user)
	if recipient.Email == "" {
		return nil
	}

	message := VerificationCode{
		Code: code, Minutes: int(to.ExpiresIn / time.Minute), Enrolling: to.Enrolling, Contact: k.config.SupportContact, URL: link, SigningIn: signingIn,
		WithoutPassword: !k.hasPassword(ctx, user), Greeting: k.Greeting(ctx, user, recipient.Email),
	}
	var mailable mail.Mailable = message
	if build := k.config.Factors.EmailCodes.Mail; build != nil {
		var err error
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					err = fmt.Errorf("keyring: Factors.EmailCodes.Mail panicked: %v", recovered)
				}
			}()
			mailable = build(ctx, message)
		}()
		if err != nil {
			return err
		}
		if mailable == nil {
			return errors.New("keyring: Factors.EmailCodes.Mail gave no email")
		}
	}

	// Sent now, not queued, as the PHP package's VerificationCode isn't:
	// the user is waiting for it, and a queued one would keep the code in
	// the jobs table.
	return mail.To(recipient).Send(ctx, mailable)
}

// sendCode sends a code for the attempt to the authenticator, as the PHP
// package's CodeFactor::send(), replacing any it sent before, and reports
// false, sending nothing, when the attempt is out of guesses: another code
// would be one nobody could use.
func (k *Keyring[U]) sendCode(ctx context.Context, user *U, settings codeSettings, current attempt, to authenticator) (bool, error) {
	owner := attemptCodes(settings.key, current.ID)
	guesses, err := guessesAt(ctx, owner)
	if err != nil {
		return false, err
	}
	if guesses >= int64(settings.maxGuesses) {
		return false, nil
	}

	code := generateCode(settings.length)
	issued, err := issueCode(ctx, settings, code, to.ID)
	if err != nil {
		return false, err
	}
	if err := replaceCode(ctx, owner, issued); err != nil {
		return false, err
	}

	recipient, err := recipientFor(ctx, to, settings)
	if err != nil {
		return false, err
	}

	return true, k.deliverCodeFor(ctx, user, settings, current, recipient, code)
}

// recipientFor is the authenticator as its factor's sender gets it, its
// secret decrypted.
func recipientFor(ctx context.Context, to authenticator, settings codeSettings) (CodeRecipient, error) {
	recipient := CodeRecipient{ID: to.ID, Name: to.Name, ExpiresIn: settings.ttl}
	if to.virtual {
		recipient.ID = ""

		return recipient, nil
	}

	rows, err := db.Table("keyring_authenticators").Select("secret", "meta").Where("id", "=", to.ID).Get[spendableRow](ctx)
	if err != nil || len(rows) == 0 {
		return recipient, err
	}
	if rows[0].Secret != nil {
		secret, err := crypt.DecryptString(ctx, *rows[0].Secret)
		if err != nil {
			return recipient, fmt.Errorf("keyring: the secret of authenticator %s can't be decrypted: %w", to.ID, err)
		}
		recipient.Secret = &secret
	}
	recipient.Meta = metaOf(rows[0].Meta)

	return recipient, nil
}

// metaOf is stored meta in its order, or none.
func metaOf(stored *string) Meta {
	if stored == nil {
		return nil
	}
	decoded, err := decodePHPJSON(*stored)
	if err != nil {
		return nil
	}
	meta, _ := decoded.(Meta)

	return meta
}

// verifyCode checks a code typed at a challenge, as the PHP package's
// CodeFactor::verify(): a code only proves the authenticator it was sent
// to, and a guess aimed at another leaves it be. The count lasts as long as
// the attempt can, and out of guesses the attempt is exhausted: only
// starting again goes on. A right code marks the authenticator used.
func verifyCode[U auth.Authenticatable](k *Keyring[U], r *web.Request, _ *U, current *attempt, shown authenticator, _ []authenticator, input map[string]any) (*verification, error) {
	settings, ok := k.config.codeSettingsOf(shown.Factor)
	if !ok {
		return nil, nil
	}

	owner := attemptCodes(settings.key, current.ID)
	sent, err := currentCode(r, owner)
	if err != nil {
		return nil, err
	}
	if !sent.sentFor(shown.ID) {
		sent = nil
	}

	valid, guesses, err := checkCode(r, owner, sent, stringField(input, "code"), current.ExpiresAt-unixNow(r), settings)
	if guesses >= int64(settings.maxGuesses) {
		current.Exhausted = true
	}
	if err != nil || !valid {
		return nil, err
	}

	if !shown.virtual {
		if err := markUsed(r, shown.ID); err != nil {
			return nil, err
		}
	}
	proof := shown.wouldProve(unixNow(r))

	return &proof, nil
}

// markUsed notes that the authenticator just proved something, as the PHP
// package's markAsUsed().
func markUsed(ctx context.Context, id string) error {
	now := storedNow(ctx)
	_, err := db.Table("keyring_authenticators").Where("id", "=", id).Update(ctx, db.Values{"last_used_at": now, "updated_at": now})

	return err
}

// beginCode begins adding a code factor, as the PHP package's
// CodeFactor::beginEnrollment(): it sends a code to the new sign-in
// method, and keeps what it will be saved with until the code comes back.
// Starting again keeps the count, or a new code would mean new guesses.
func (k *Keyring[U]) beginCode(r *web.Request, user *U, settings codeSettings, input map[string]any) (begun, error) {
	owner := enrollmentCodes(settings.key, k.enrollmentOwner(user))
	guesses, err := guessesAt(r, owner)
	if err != nil {
		return begun{}, err
	}
	if guesses >= int64(settings.maxGuesses) {
		return begun{}, refusedBecause(ReasonTooManyCodes, "code", enrollmentTooManyCodes)
	}

	var made NewCodeAuthenticator
	for _, factor := range k.codeFactors {
		if factor.Key != settings.key {
			continue
		}
		if maker, ok := factor.Sender.(MakesCodeAuthenticators[U]); ok {
			if made, err = maker.NewAuthenticator(r, user, input); err != nil {
				return begun{}, err
			}
		}
	}
	name := laravelTrimmed(made.Name)
	if name == "" {
		name = nameFrom(input, settings.defaultName)
	}

	code := generateCode(settings.length)
	reference := str.Random(40)
	issued, err := issueCode(r, settings, code, reference)
	if err != nil {
		return begun{}, err
	}
	if err := replaceCode(r, owner, issued); err != nil {
		return begun{}, err
	}

	to := CodeRecipient{Name: name, Secret: made.Secret, Meta: made.Meta, Enrolling: true, ExpiresIn: settings.ttl}
	if err := k.deliverCode(r, user, settings, to, code); err != nil {
		return begun{}, err
	}

	state := map[string]any{"reference": reference, "name": name, "secret": made.Secret}
	if len(made.Meta) > 0 {
		meta, err := phpJSON(made.Meta)
		if err != nil {
			return begun{}, err
		}
		state["meta"] = meta
	}

	return begun{props: ordered{{"length", settings.length}, {"sent", true}}, state: state}, nil
}

// confirmCode checks the code that confirms adding a code factor, as the
// PHP package's CodeFactor::confirmEnrollment(): the sign-in method to
// save, nil for a wrong code, or the refusal once the enrollment is out of
// guesses. A code only confirms the enrollment it was sent for: the name
// and what to save are this session's, and may be from one begun before
// the one the code went out for.
func (k *Keyring[U]) confirmCode(r *web.Request, settings codeSettings, kept enrollment, input map[string]any) (*adding, error) {
	owner := enrollmentCodes(settings.key, kept.User)
	sent, err := currentCode(r, owner)
	if err != nil {
		return nil, err
	}
	if !sent.sentFor(kept.text("reference")) {
		sent = nil
	}

	valid, guesses, err := checkCode(r, owner, sent, stringField(input, "code"), seconds(k.config.EnrollmentsFor), settings)
	if err != nil {
		return nil, err
	}
	if !valid {
		if guesses >= int64(settings.maxGuesses) {
			return nil, refusedBecause(ReasonTooManyCodes, "code", enrollmentTooManyCodes)
		}

		return nil, nil
	}

	name := kept.text("name")
	if name == "" {
		name = settings.defaultName
	}
	new := &adding{Factor: settings.key, Name: nameFrom(input, name)}
	if secret, ok := kept.State["secret"].(string); ok {
		new.Secret = &secret
	}
	if meta := kept.text("meta"); meta != "" {
		new.Meta = metaOf(&meta)
	}

	return new, nil
}

// maskAddress is an address as an emailed code's sign-in method hints at
// it, as the PHP package's MailText::maskAddress(): its first character,
// then the domain, such as t•••@example.com.
func maskAddress(email string) string {
	name, domain, _ := strings.Cut(email, "@")
	first := ""
	for _, r := range name {
		first = string(r)

		break
	}

	return first + "•••@" + domain
}

// hinted is the authenticators with an emailed code's hint of the user's
// address, as the PHP package's EmailCode::present() gives it.
func (k *Keyring[U]) hinted(user *U, authenticators []authenticator) []authenticator {
	address, _ := columnText(user, k.config.Email)
	for i := range authenticators {
		if authenticators[i].Factor == "email-code" {
			authenticators[i].hint = maskAddress(address)
		}
	}

	return authenticators
}

// VerificationCode is the email a code goes out in, for signing in with an
// emailed code or for adding one as a sign-in method (Enrolling), as the
// PHP package's VerificationCode notification. It's a mail.Mailable, never
// queued, so it arrives while the user waits; give [EmailCodes.Mail] a
// function to send the application's own. It never prints the code or the
// link.
//
// The code is in a line of its own, as one run of digits beside the word
// "code", in the HTML and the plain-text part alike. That's what mail apps
// look for when they offer to copy a code or fill it in. Nothing promises
// they will: it's their guess, not a standard. It isn't in the subject,
// which mail providers and apps keep in their logs.
type VerificationCode struct {
	Code string
	// Minutes is how long the code works.
	Minutes   int
	Enrolling bool
	// Contact is [Config.SupportContact]: a page's URL or an address, or
	// "".
	Contact string
	// URL is the sign-in link, when emailed codes send one
	// ([EmailCodes.Link]), or "": a button that signs in from the browser
	// that started, and anywhere else opens a page asking for the code to
	// be typed in the browser that started.
	URL string
	// SigningIn is whether the code signs in on its own
	// ([EmailCodesAsSignIn]), which anyone can ask for with the address:
	// one nobody asked for says nothing about the password.
	SigningIn bool
	// WithoutPassword is whether the user has no password to change, so
	// they're told to sign out of their other sessions instead.
	WithoutPassword bool
	// Greeting is the greeting for the user, such as "Hello Taylor,", from
	// [Keyring.GreetUsing], or "" for none. It's plain text, so escape it in
	// HTML.
	Greeting string
}

// String hides the code and the link, so they never reach a log.
func (c VerificationCode) String() string {
	return "keyring.VerificationCode{[redacted]}"
}

// GoString hides them from %#v too.
func (c VerificationCode) GoString() string {
	return c.String()
}

// Build returns Keyring's own email, with the PHP package's lines: the
// Greeting when there's one, the code (Your verification code is 48291374), how long it works, the "Sign
// in" button and which browser it works in when there's a link, what to do
// if it wasn't the user, and who to contact. A plain-text body, its lines
// a blank line apart and the button as "Sign in: " and its URL, and an
// HTML one with everything escaped, without Laravel's notification layout,
// as the other emails have it.
func (c VerificationCode) Build(context.Context) mail.Message {
	notYou := "If you didn't try to sign in, someone may know your password. Please change it."
	switch {
	case c.SigningIn:
		notYou = "If you didn't try to sign in, you can ignore this email. Nobody can sign in without this code."
	case c.WithoutPassword:
		notYou = "If you didn't ask for this code, someone may be signed in to your account. Please sign out of your other sessions and check your sign-in methods."
	case c.Enrolling:
		notYou = "If you didn't ask to add this email as a sign-in method, someone may be signed in to your account. Please change your password."
	}
	first := "Your verification code is " + c.Code
	expires := "It expires in " + strconv.Itoa(c.Minutes) + " minutes."

	text, htmlLines := opening(c.Greeting)
	text = append(text, first, expires)
	htmlLines = append(htmlLines, paragraph(first), paragraph(expires))

	if c.URL != "" {
		const which = "The button only works in the browser where you started signing in. Anywhere else, type the code in that browser instead."
		text = append(text, "Sign in: "+c.URL, which)
		htmlLines = append(htmlLines, `<p><a href="`+html.EscapeString(c.URL)+`">Sign in</a></p>`, paragraph(which))
	}

	text = append(text, notYou)
	htmlLines = append(htmlLines, paragraph(notYou))

	if c.Contact != "" {
		const line = "If this wasn't you and you need help, contact us:"
		text = append(text, line+" "+c.Contact)
		if href := contactHref(c.Contact); href != "" {
			htmlLines = append(htmlLines, "<p>"+html.EscapeString(line)+` <a href="`+html.EscapeString(href)+`">`+html.EscapeString(c.Contact)+"</a></p>")
		} else {
			htmlLines = append(htmlLines, paragraph(line+" "+c.Contact))
		}
	}

	return mail.Message{Subject: "Your verification code", Text: strings.Join(text, "\n\n"), HTML: strings.Join(htmlLines, "\n")}
}
