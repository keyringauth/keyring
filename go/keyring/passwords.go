package keyring

import (
	"context"
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/httpclient"
	"go.laravel.com/validation"
	"go.laravel.com/web"
	"golang.org/x/text/unicode/norm"
)

// ShortestPassword is the fewest characters any setting may let a password
// have (OWASP ASVS 5.0.0 6.2.1, NIST SP 800-63B-4 Sec. 3.1.1.2), as the PHP
// package's PasswordRules::SHORTEST. Register refuses a Passwords.MinWithMFA
// or MinWithoutMFA under it, rather than raise it quietly.
const ShortestPassword = 8

// commonList is the PHP package's list of the most common passwords long
// enough to pass the length rules: the top 10,000 of 8 characters or more
// and the top 3,000 of 15 or more, trimmed and lowercased. The module keeps
// a copy, so it builds on its own; the PHP package's suite holds it to its
// file. The README beside it has the licence (SecLists, MIT).
//
//go:embed resources/passwords/common.txt
var commonList string

// commonPasswords is the list, read once, as a set.
var commonPasswords = sync.OnceValue(func() map[string]struct{} {
	set := make(map[string]struct{}, 13_100)
	for line := range strings.Lines(commonList) {
		if line = strings.TrimRight(line, "\r\n"); line != "" {
			set[line] = struct{}{}
		}
	}

	return set
})

// lookalikes are the characters people swap for the letters they look
// like, so k3yr1ng reads as keyring. 1, i and l all read as one letter.
var lookalikes = map[rune]rune{'0': 'o', '1': 'i', 'l': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's'}

// publicMail are where anyone can have an address, by the first label of
// the domain (gmail.com, yahoo.co.uk). It says nothing about the user,
// unlike the megacorp of megacorp.example.
var publicMail = []string{
	"gmail", "googlemail", "outlook", "hotmail", "live", "yahoo", "ymail", "icloud", "proton", "protonmail",
	"fastmail", "tutanota", "yandex", "zoho", "mail", "email",
}

// breaches is Have I Been Pwned's range search: every breached hash that
// starts with five characters.
const breaches = "https://api.pwnedpasswords.com/range/"

// The messages the rules refuse a password with, the PHP package's and
// Laravel's, with :attribute for the field.
const (
	commonMessage    = "That password is too common. Choose another."
	contextMessage   = "Your password can't be made up of your name, your email address or the name of this site. Add some words of your own."
	uncheckedMessage = "We couldn't check that password against known data breaches just now. Please try again in a moment."
	breachedMessage  = "The given :attribute has appeared in a data leak. Please choose a different :attribute."
	nullByteMessage  = "The :attribute can't contain a null character."
	tooLongMessage   = "The :attribute is too long. It can take up 72 bytes: that's 72 plain letters, digits and symbols, and fewer with accented letters, other alphabets or emoji."
)

// breachCheck is which breach check a new password gets.
type breachCheck int

const (
	noBreachCheck breachCheck = iota
	// lenientBreachCheck is Laravel's: a password Have I Been Pwned
	// couldn't be asked about passes.
	lenientBreachCheck
	// strictBreachCheck is Keyring's own, with Passwords.RefuseUnchecked:
	// one it couldn't be asked about is refused.
	strictBreachCheck
)

// PasswordRules are the rules for a new password, as the PHP package's
// PasswordRules::for() builds them, for the application's registration
// (and its password changes and resets) to check the form with: a
// validation.Rule, which reads the field's _confirmation beside it, and
// refuses with each rule the password breaks, in the PHP package's order
// and with its messages:
//
//   - Required, and the same as its confirmation.
//   - At least Passwords.MinWithMFA characters for a user with a second
//     factor, else Passwords.MinWithoutMFA (at registration too), and at
//     most Passwords.Max, counted in the NFC form Keyring gives the
//     application's actions.
//   - Not in a breach Have I Been Pwned knows of, when
//     Passwords.Uncompromised asks (in production by default). Only the
//     first five characters of the password's SHA-1 are sent. A password
//     that couldn't be checked passes, as Laravel's check lets it, unless
//     Passwords.RefuseUnchecked.
//   - Not one of the most common passwords, whatever its case and with or
//     without spaces around it.
//   - Not made up of the application's name (APP_NAME), the words in
//     Passwords.Context, the user's name, their address or the
//     organisation it's at, with or without digits and punctuation around
//     them, and with look-alike characters read as letters. The password
//     is compared whole, as NIST SP 800-63B-4 asks (Sec. 3.1.1.2): "Taylor
//     rides a blue bicycle" passes, and "taylor.otwell.2026" doesn't.
//   - No longer than bcrypt's 72 bytes, and without a NUL.
//
// Get them from [Keyring.PasswordRules], and use them as the password's
// only rule:
//
//	rules, err := keyring.From[models.User](r).PasswordRules(r, nil)
//	...
//	rule.Field(&f.Password, rules.Context(f.Name, f.Email))
//
// Leave out rules about which characters it has: OWASP ASVS 5.0.0 (6.2.5)
// and NIST SP 800-63B-4 (Sec. 3.1.1.2) want any composition accepted.
type PasswordRules struct {
	min    int
	max    int
	breach breachCheck
	// site are the application's names: APP_NAME and Passwords.Context.
	site []string
	// personal are the user's: their name and address, and the words
	// given at registration.
	personal []string
}

// PasswordRules returns the rules for a new password of user, or for a new
// user's at registration when user is nil: Passwords.MinWithMFA characters
// once the user has a second factor, and their name and address counted
// as words of their own. At registration, add the name and address given
// with [PasswordRules.Context].
func (k *Keyring[U]) PasswordRules(ctx context.Context, user *U) (PasswordRules, error) {
	withMFA := false
	if user != nil {
		has, err := k.hasSecondFactor(ctx, user)
		if err != nil {
			return PasswordRules{}, err
		}
		withMFA = has
	}

	app := config.From(ctx).App
	rules := passwordRulesUnder(k.config.Passwords, app.Name, app.Env == config.Production, withMFA)
	if user != nil {
		if name, ok := optionalText(user, "Name"); ok {
			rules.personal = append(rules.personal, name)
		}
		// What they sign in with, as the PHP package reads the username
		// attribute: a handle of their own, where it isn't the address.
		if username, ok := columnText(user, k.config.Username); ok {
			rules.personal = append(rules.personal, username)
		}
		rules.personal = append(rules.personal, emailOf(user))
	}

	return rules, nil
}

// passwordRulesUnder are the rules the settings give, for an application
// named app.
func passwordRulesUnder(settings Passwords, app string, production, withMFA bool) PasswordRules {
	checks := production
	if settings.Uncompromised != nil {
		checks = *settings.Uncompromised
	}

	rules := PasswordRules{min: settings.MinWithoutMFA, max: settings.Max, site: append([]string{app}, settings.Context...)}
	if withMFA {
		rules.min = settings.MinWithMFA
	}
	switch {
	case checks && settings.RefuseUnchecked:
		rules.breach = strictBreachCheck
	case checks:
		rules.breach = lenientBreachCheck
	}

	return rules
}

// AllowPasswordsWhen decides who has a password, as the PHP package's
// allowPasswordsWhen(), for an application that turns passwords off for
// some users (a group that signs in with passkeys alone, say) while
// Factors.Password is on. For someone it turns away the password counts
// for nothing, whatever the users table holds: signing in with it is
// refused as a wrong password is, and takes as long; PUT and DELETE
// /user/password are a 404; a reset link is never sent, and one sent
// before is refused as a bad token, since a reset would unlink their
// identity providers; and [Keyring.RequirePasswordChange] holds nobody.
//
// The hash stays where it is: once it says yes again, the password works
// again, unless [Keyring.ForceRemovePassword] took it away meanwhile. It's
// asked wherever Keyring looks at a password, so answer from the user
// you're given rather than with a query.
func (k *Keyring[U]) AllowPasswordsWhen(allowed func(ctx context.Context, user *U) bool) *Keyring[U] {
	k.passwordGate = allowed

	return k
}

// AllowsPassword reports whether the user may have a password, as the PHP
// package's Keyring::allowsPassword(): Factors.Password is on, and
// [Keyring.AllowPasswordsWhen] lets them. Whether they have one set is
// another matter: a user who signed up with an identity provider has
// none, and sets a first one with PUT /user/password.
func (k *Keyring[U]) AllowsPassword(ctx context.Context, user *U) bool {
	if !k.config.Factors.Password {
		return false
	}

	return k.passwordGate == nil || k.passwordGate(ctx, user)
}

// passwordOf is the user's password hash as Keyring counts it: "" for a
// user who has none, or may not have one (AllowsPassword).
func (k *Keyring[U]) passwordOf(ctx context.Context, user *U) string {
	if !k.AllowsPassword(ctx, user) {
		return ""
	}

	return passwordOf(user)
}

// hasPassword reports whether the user has a password that counts, as the
// PHP package's "has a password": one is stored, and they may have it.
func (k *Keyring[U]) hasPassword(ctx context.Context, user *U) bool {
	return k.passwordOf(ctx, user) != ""
}

// hasSecondFactor reports whether the user has a second factor, as the PHP
// package's UserKeyring::hasSecondFactor(): their authenticators, recovery
// codes aside, could prove two kinds of factor.
func (k *Keyring[U]) hasSecondFactor(ctx context.Context, user *U) (bool, error) {
	authenticators, err := loadAuthenticators(ctx, k.config, accountOf(k.config, user), k.hasPassword(ctx, user))
	if err != nil {
		return false, err
	}

	now := unixNow(ctx)
	var provable []verification
	for _, a := range withoutFallbacks(authenticators) {
		provable = append(provable, a.wouldProve(now))
	}

	return aal2().isMetBy(provable), nil
}

// optionalText is a string or *string field of the user's, if the type has
// it.
func optionalText[U any](user *U, name string) (string, bool) {
	field, ok := reflect.TypeFor[U]().FieldByName(name)
	if !ok || field.Type.Kind() != reflect.String && (field.Type.Kind() != reflect.Pointer || field.Type.Elem().Kind() != reflect.String) {
		return "", false
	}

	return textOf(user, name), true
}

// columnText is the user's string or *string field for a column, as
// Laravel for Go's models map columns to fields, if the type has one.
func columnText[U any](user *U, column string) (string, bool) {
	for _, field := range db.Fields(reflect.TypeFor[U]()) {
		if field.Column != column {
			continue
		}
		// Through an embedded pointer that's nil, the field has no value:
		// as a nil *string, it's there and empty.
		value, err := reflect.ValueOf(user).Elem().FieldByIndexErr(field.Index)
		if err != nil {
			kind := reflect.TypeFor[U]().FieldByIndex(field.Index).Type
			if kind.Kind() == reflect.Pointer {
				kind = kind.Elem()
			}

			return "", kind.Kind() == reflect.String
		}
		switch {
		case value.Kind() == reflect.String:
			return value.String(), true
		case value.Kind() == reflect.Pointer && value.Type().Elem().Kind() == reflect.String:
			if value.IsNil() {
				return "", true
			}

			return value.Elem().String(), true
		}

		return "", false
	}

	return "", false
}

// Context adds words a password mustn't be made of while there's no user
// yet, as at registration: the name and address given.
func (p PasswordRules) Context(words ...string) PasswordRules {
	p.personal = append(append([]string{}, p.personal...), words...)

	return p
}

// AtLeast asks for at least n characters, as adding min:20 to the PHP
// package's Password rule does. It only ever raises the minimum: a number
// under the one the settings ask for leaves that.
func (p PasswordRules) AtLeast(n int) PasswordRules {
	p.min = max(p.min, n, ShortestPassword)

	return p
}

// AtMost allows at most n characters instead, none for zero.
func (p PasswordRules) AtMost(n int) PasswordRules {
	p.max = max(n, 0)

	return p
}

// MinLength is the fewest characters the rules ask for.
func (p PasswordRules) MinLength() int {
	return p.min
}

// Implicit has the rules check a password that's missing or blank too,
// which they refuse as required.
func (PasswordRules) Implicit() bool {
	return true
}

// Validate checks the field, and its confirmation beside it, refusing with
// every rule it breaks.
func (p PasswordRules) Validate(ctx context.Context, field validation.Field) error {
	confirmation := field.Confirmation()
	failures := p.failures(ctx, field.Value, field.Present, confirmation.Value, confirmation.Present)
	if len(failures) == 0 {
		return nil
	}

	errs := make([]error, 0, len(failures))
	for _, failure := range failures {
		errs = append(errs, &validation.Failure{Rule: "password", Message: failure})
	}

	return errors.Join(errs...)
}

// Check checks input's password and password_confirmation, for an action
// that validates a map, and returns the password once it passes, or a
// validation error with every rule it breaks on password.
func (p PasswordRules) Check(ctx context.Context, input map[string]any) (string, error) {
	password, present := input["password"]
	confirmation, confirmed := input["password_confirmation"]
	failures := p.failures(ctx, password, present, confirmation, confirmed)
	if len(failures) == 0 {
		text, _ := password.(string)

		return text, nil
	}

	messages := make([]string, 0, len(failures))
	for _, failure := range failures {
		messages = append(messages, strings.ReplaceAll(failure, ":attribute", "password"))
	}

	return "", &web.InputError{Fields: validation.Errors{{Field: "password", Messages: messages}}}
}

// failures are the messages of each rule the password breaks, in the PHP
// package's order, with :attribute for the field.
func (p PasswordRules) failures(ctx context.Context, value any, present bool, confirmation any, confirmed bool) []string {
	// Laravel's required: nothing else is checked without it.
	if !present || blank(value) {
		return []string{"The :attribute field is required."}
	}

	var failures []string
	password, isText := value.(string)
	if !isText {
		// Laravel's string, confirmed and Password rule, which measures
		// what isn't text as its size rules do with string beside them: a
		// list by its items, anything else as PHP writes it.
		failures = append(failures, "The :attribute field must be a string.")
		if !confirmed || !reflect.DeepEqual(confirmation, value) {
			failures = append(failures, "The :attribute field confirmation does not match.")
		}
		switch size := phpSize(value); {
		case size < p.min:
			failures = append(failures, "The :attribute field must be at least "+strconv.Itoa(p.min)+" characters.")
		case p.max > 0 && size > p.max:
			failures = append(failures, "The :attribute field must not be greater than "+strconv.Itoa(p.max)+" characters.")
		}

		return failures
	}
	if other, ok := confirmation.(string); !confirmed || !ok || other != password {
		failures = append(failures, "The :attribute field confirmation does not match.")
	}

	length := utf8.RuneCountInString(password)
	switch {
	case length < p.min:
		failures = append(failures, "The :attribute field must be at least "+strconv.Itoa(p.min)+" characters.")
	case p.max > 0 && length > p.max:
		failures = append(failures, "The :attribute field must not be greater than "+strconv.Itoa(p.max)+" characters.")
	case p.breach == lenientBreachCheck && pwned(ctx, password):
		failures = append(failures, breachedMessage)
	}

	if isCommon(password) {
		failures = append(failures, commonMessage)
	}
	if madeOfContext(password, p.site, p.personal) {
		failures = append(failures, contextMessage)
	}
	if message := unhashable(password); message != "" {
		failures = append(failures, message)
	}
	if p.breach == strictBreachCheck {
		if message := notBreached(ctx, password, p.min); message != "" {
			failures = append(failures, message)
		}
	}

	return failures
}

// phpSize is the size Laravel's min and max give a value that isn't a
// string, with string among its rules: a list's or an object's items, and
// the characters of anything else as PHP casts it to a string (true is
// "1", false "", a number its digits). A JSON number is read as PHP
// decodes it: a whole one in range as an integer, and anything else as a
// float, measured in the shortest form that reads back the same, which is
// PHP's but for a float of 15 digits or more.
func phpSize(value any) int {
	switch value := value.(type) {
	case []any:
		return len(value)
	case map[string]any:
		return len(value)
	case bool:
		if value {
			return 1
		}

		return 0
	case float64:
		if value == math.Trunc(value) && math.Abs(value) < 1<<63 {
			return len(strconv.FormatInt(int64(value), 10))
		}
		written, _ := phpFloat(value)

		return len(written)
	case int:
		return len(strconv.Itoa(value))
	case int64:
		return len(strconv.FormatInt(value, 10))
	}

	return utf8.RuneCountInString(fmt.Sprint(value))
}

// phpTrimmed are the characters PHP's trim() takes off.
const phpTrimmed = " \t\n\r\x00\x0B"

// blank is empty as Laravel's required has it: null, a string of nothing
// but spaces, or an empty list or object.
func blank(value any) bool {
	switch value := value.(type) {
	case nil:
		return true
	case string:
		return strings.Trim(value, phpTrimmed) == ""
	case []any:
		return len(value) == 0
	case map[string]any:
		return len(value) == 0
	}

	return false
}

// isCommon reports whether the password is one of the most common,
// whatever its case and with or without spaces around it.
func isCommon(password string) bool {
	_, common := commonPasswords()[strings.ToLower(strings.Trim(password, phpTrimmed))]

	return common
}

// madeOfContext reports whether the password is made up of nothing but
// the application's names and the user's words, as the PHP package's
// withoutContext(). Words under four characters turn up by chance too
// often to count, except a whole name of the application's, which counts
// from three ("IBM"). A name of several words also counts run together
// ("My App" as myapp).
func madeOfContext(password string, site, personal []string) bool {
	names := make([][]string, 0, len(site))
	for _, name := range site {
		names = append(names, words(name))
	}

	var candidates []string
	for _, value := range personal {
		candidates = append(candidates, personalWords(value)...)
	}
	for _, name := range names {
		candidates = append(candidates, name...)
	}
	candidates = filterRunes(candidates, 4)
	var joined []string
	for _, name := range names {
		joined = append(joined, strings.Join(name, ""))
	}
	candidates = append(candidates, filterRunes(joined, 3)...)

	var known []string
	seen := map[string]bool{}
	for _, word := range candidates {
		if word = letters(word); word != "" && !seen[word] {
			seen[word] = true
			known = append(known, word)
		}
	}

	// Read twice: with digits and punctuation as padding ("keyring2026" is
	// the word and a year), and with them as the letters they look like
	// ("k3yr1ng" is the word).
	for _, reading := range []string{plain(letters(password)), letters(plain(password))} {
		if reading != "" && onlyWords(reading, known) {
			return true
		}
	}

	return false
}

// filterRunes keeps the words of at least n characters.
func filterRunes(words []string, n int) []string {
	var kept []string
	for _, word := range words {
		if utf8.RuneCountInString(word) >= n {
			kept = append(kept, word)
		}
	}

	return kept
}

// onlyWords reports whether a run of letters is nothing but the given
// words, one after another, in any order and any number of times.
func onlyWords(letters string, words []string) bool {
	reached := make([]bool, len(letters)+1)
	reached[0] = true
	for at := range len(letters) {
		if !reached[at] {
			continue
		}
		for _, word := range words {
			if strings.HasPrefix(letters[at:], word) {
				reached[at+len(word)] = true
			}
		}
	}

	return reached[len(letters)]
}

// letters is only the letters of a value: digits, spaces and punctuation
// are what people put around a word to make it look like more.
func letters(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) {
			return r
		}

		return -1
	}, value)
}

// personalWords are the words in something about the user. Of an address,
// that's what comes before the @ and the first label of its domain, where
// the organisation's name usually is, unless anyone can have an address
// there.
func personalWords(value string) []string {
	at := strings.LastIndex(value, "@")
	if at < 0 {
		return words(value)
	}

	organisation, _, _ := strings.Cut(value[at+1:], ".")
	found := words(value[:at])
	if !slices.Contains(publicMail, strings.ToLower(organisation)) {
		found = append(found, words(organisation)...)
	}

	return found
}

// words are the runs of letters and digits in a value, as plain reads it.
func words(value string) []string {
	return strings.FieldsFunc(plain(value), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	})
}

// plain is a value lowercased, with look-alike characters read as their
// letters. Used on both sides of a comparison, so it only ever makes more
// things match.
func plain(value string) string {
	return strings.Map(func(r rune) rune {
		if letter, ok := lookalikes[r]; ok {
			return letter
		}

		return r
	}, strings.ToLower(value))
}

// pwned is Laravel's uncompromised() check, as its NotPwnedVerifier asks
// Have I Been Pwned: true when the password is in a breach it knows of.
// One it couldn't be asked about isn't: the failure is reported, and the
// password passes.
func pwned(ctx context.Context, password string) bool {
	sum := sha1.Sum([]byte(password))
	hashed := strings.ToUpper(hex.EncodeToString(sum[:]))

	res, err := httpclient.Header("Add-Padding", "true").Timeout(breachTimeout(ctx, 30*time.Second)).Get(ctx, breaches+hashed[:5])
	if err != nil {
		laravel.Report(ctx, err)

		return false
	}
	if !res.Successful() {
		return false
	}

	for line := range strings.Lines(strings.TrimSpace(res.Text())) {
		suffix, count, ok := strings.Cut(line, ":")
		if !ok || hashed[:5]+suffix != hashed {
			continue
		}
		if n, _ := strconv.Atoi(strings.TrimSpace(count)); n > 0 {
			return true
		}
	}

	return false
}

// breachLeeway is how much of a deadline a breach check leaves the action
// that asked for it, to save the password it lets through.
const breachLeeway = time.Second

// breachTimeout is how long a breach check waits for Have I Been Pwned:
// limit, or less when ctx's deadline comes sooner, as it does for an
// action run under the owner's lock (underOwnerLock), leaving breachLeeway
// of it so the action can still save a password the check lets through. A
// check that runs out is one Have I Been Pwned couldn't be asked about, as
// Laravel's is once its 30 seconds are up.
func breachTimeout(ctx context.Context, limit time.Duration) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return limit
	}

	return min(limit, max(time.Until(deadline)-breachLeeway, time.Millisecond))
}

// listed is what any range Have I Been Pwned read out has: a hash's 35
// characters and a count.
var listed = regexp.MustCompile(`(?mi)^[0-9A-F]{35}:\d`)

// notBreached is Keyring's own breach check, with
// Passwords.RefuseUnchecked, as the PHP package's notBreached(): Have I
// Been Pwned is asked the same way, and a password it got no answer about
// is refused. It only asks that one host: no redirect is followed. One too
// short to be taken anyway isn't sent. It returns the message to refuse
// with, or "".
func notBreached(ctx context.Context, password string, min int) string {
	if utf8.RuneCountInString(password) < min {
		return ""
	}

	sum := sha1.Sum([]byte(password))
	hashed := strings.ToUpper(hex.EncodeToString(sum[:]))

	res, err := httpclient.Header("Add-Padding", "true").
		Timeout(breachTimeout(ctx, 10*time.Second)).
		CheckRedirect(func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }).
		Get(ctx, breaches+hashed[:5])
	if err != nil {
		laravel.Report(ctx, err)

		return uncheckedMessage
	}
	if res.Failed() {
		laravel.Report(ctx, fmt.Errorf("keyring: Have I Been Pwned answered %d", res.Status))

		return uncheckedMessage
	}

	// A range that was read always lists hashes, so anything else is no
	// answer.
	body := res.Text()
	if !listed.MatchString(body) {
		return uncheckedMessage
	}

	// The padding added so an answer's size gives nothing away counts zero.
	if regexp.MustCompile(`(?mi)^` + hashed[5:] + `:0*[1-9]`).MatchString(body) {
		return breachedMessage
	}

	return ""
}

// normalizePassword is a password as Keyring hashes and checks it, as the
// PHP package's PasswordRules::normalize(): in Unicode's NFC form, as NIST
// SP 800-63B-4 recommends (Sec. 3.1.1.2). The same "é" is one code point
// from one keyboard and two from another, and without this the two
// wouldn't match. Bytes that aren't UTF-8 have no form to put them in and
// stay as they are.
func normalizePassword(password string) string {
	if !utf8.ValidString(password) {
		return password
	}

	return norm.NFC.String(password)
}

// normalizePasswords puts the request's password fields in NFC, as the PHP
// package's PasswordRules::normalizeInput(), for an action that validates
// and saves one: the rules then measure what will be hashed.
func normalizePasswords(r *web.Request) {
	r.Transform(func(key string, value any) any {
		if text, ok := value.(string); ok && (key == "password" || key == "password_confirmation" || key == "current_password") {
			return normalizePassword(text)
		}

		return value
	})
}

// unhashable is why bcrypt can't take a new password, as the PHP package's
// PasswordRules::hashable(), with :attribute for the field: a longer one
// is refused rather than cut short, and it can't hash a NUL. It's "" for
// one it can. Laravel for Go hashes with bcrypt alone.
func unhashable(password string) string {
	switch {
	case strings.ContainsRune(password, 0):
		return nullByteMessage
	case len(password) > hash.MaxBytes:
		return tooLongMessage
	}

	return ""
}
