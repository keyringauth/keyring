package keyring

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/config"
)

// rulesFor are the rules for an application named app, with context as its
// own words and user as the user's name and address, for a user with a
// second factor (mfa: eight characters) or without (fifteen).
func rulesFor(app string, context, user []string, mfa bool) PasswordRules {
	settings := configFromEnv(config.NewEnv(nil)).Passwords
	settings.Context = context

	return passwordRulesUnder(settings, app, false, mfa).Context(user...)
}

// failuresOf are the messages the rules refuse password with, confirmed.
func failuresOf(rules PasswordRules, password any) []string {
	return rules.failures(context.Background(), password, true, password, true)
}

func passes(rules PasswordRules, password string) bool {
	return len(failuresOf(rules, password)) == 0
}

func TestPasswordsAreComparedInNFC(t *testing.T) {
	if got := normalizePassword("é"); got != "é" {
		t.Errorf("e and a combining acute are %q, want é", got)
	}
	if got := normalizePassword("\xff\xfe"); got != "\xff\xfe" {
		t.Errorf("bytes that aren't UTF-8 became %q, want them as they were", got)
	}
}

func TestANewPasswordBreaksTheRulesInThePHPPackagesOrderWithItsMessages(t *testing.T) {
	rules := rulesFor("Keyring Example", nil, nil, false)
	background := context.Background()

	for name, test := range map[string]struct {
		failures []string
		want     []string
	}{
		"missing": {rules.failures(background, nil, false, nil, false), []string{"The :attribute field is required."}},
		"blank":   {failuresOf(rules, "   "), []string{"The :attribute field is required."}},
		"short and unconfirmed": {rules.failures(background, "short", true, "other", true), []string{
			"The :attribute field confirmation does not match.",
			"The :attribute field must be at least 15 characters.",
		}},
		"no confirmation": {rules.failures(background, "a long passphrase for me", true, nil, false), []string{
			"The :attribute field confirmation does not match.",
		}},
		"too long": {failuresOf(rules, strings.Repeat("a", 129)), []string{
			"The :attribute field must not be greater than 128 characters.",
			tooLongMessage,
		}},
		"common":   {failuresOf(rules, "1qaz2wsx3edc4rfv"), []string{commonMessage}},
		"context":  {failuresOf(rules, "keyring example 2026!!"), []string{contextMessage}},
		"nul byte": {failuresOf(rules, "a long passphrase\x00with a nul"), []string{nullByteMessage}},
	} {
		if !slices.Equal(test.failures, test.want) {
			t.Errorf("%s: %q, want %q", name, test.failures, test.want)
		}
	}
}

func TestAnApplicationMayAllowFewerCharactersAtMost(t *testing.T) {
	rules := rulesFor("Keyring", nil, nil, false).AtMost(20)

	if got := failuresOf(rules, "a long passphrase for me and more"); !slices.Equal(got, []string{"The :attribute field must not be greater than 20 characters."}) {
		t.Errorf("a password over the most is refused with %q", got)
	}
	if !passes(rules, "a long passphrase!") {
		t.Error("a password within the most is refused")
	}
}

func TestTheMinimumIsOnlyEverRaised(t *testing.T) {
	// Never lower than the settings ask, nor under eight.
	if got := rulesFor("Keyring", nil, nil, false).AtLeast(4).MinLength(); got != 15 {
		t.Errorf("asking for four leaves %d, want 15", got)
	}
	if got := rulesFor("Keyring", nil, nil, true).AtLeast(4).MinLength(); got != 8 {
		t.Errorf("asking for four with a second factor leaves %d, want 8", got)
	}

	settings := configFromEnv(config.NewEnv(nil)).Passwords
	settings.MinWithMFA = 4
	if got := passwordRulesUnder(settings, "Keyring", false, true).AtLeast(0).MinLength(); got != 8 {
		t.Errorf("a setting of four, raised by nothing, is %d, want 8", got)
	}

	longer := rulesFor("Keyring", nil, nil, false).AtLeast(20)
	if longer.MinLength() != 20 || passes(longer, "a long passphrase") {
		t.Error("asking for twenty didn't refuse seventeen")
	}
}

func TestTheCommonPasswordsAreThePHPPackagesOwn(t *testing.T) {
	if got := len(commonPasswords()); got != 13_052 {
		t.Errorf("the list has %d passwords, want 13,052", got)
	}

	// The PHP package's file, when the module is built in its repository:
	// the copy has to match it.
	if theirs, err := os.ReadFile("../../resources/passwords/common.txt"); err == nil && string(theirs) != commonList {
		t.Error("resources/passwords/common.txt has changed: copy it to go/keyring/resources/passwords")
	}
}

func TestAPasswordThatIsntTextIsRefusedAsLaravelsRulesRefuseIt(t *testing.T) {
	// The messages Laravel's required|string|confirmed and Password::min(15)
	// ->max(128) give, run in PHP: what isn't text is measured as the size
	// rules measure it beside string, and isn't read for the user's words.
	rules := rulesFor("Keyring", nil, []string{"taylor"}, false)
	background := context.Background()
	str, unconfirmed := "The :attribute field must be a string.", "The :attribute field confirmation does not match."
	short, long := "The :attribute field must be at least 15 characters.", "The :attribute field must not be greater than 128 characters."

	for name, test := range map[string]struct {
		value, confirmation any
		want                []string
	}{
		"a list":                      {[]any{"taylor", "taylor"}, []any{"taylor", "taylor"}, []string{str, short}},
		"a list unconfirmed":          {[]any{"taylor", "taylor"}, nil, []string{str, unconfirmed, short}},
		"a long list":                 {make([]any, 129), make([]any, 129), []string{str, long}},
		"an object":                   {map[string]any{"a": "taylor"}, map[string]any{"a": "taylor"}, []string{str, short}},
		"a number":                    {float64(12_345_678), float64(12_345_678), []string{str, short}},
		"a number unconfirmed":        {float64(12_345_678), nil, []string{str, unconfirmed, short}},
		"a number of eighteen digits": {float64(123_456_789_012_345_678), float64(123_456_789_012_345_678), []string{str}},
		"a number with a fraction":    {1.5, 1.5, []string{str, short}},
		"true":                        {true, true, []string{str, short}},
	} {
		if got := rules.failures(background, test.value, true, test.confirmation, test.confirmation != nil); !slices.Equal(got, test.want) {
			t.Errorf("%s is refused with %q, want %q", name, got, test.want)
		}
	}
}

func TestTheMostCommonPasswordsAreRefusedWhateverTheirCaseAndSpaces(t *testing.T) {
	rules := rulesFor("Keyring", nil, nil, true)

	if !passes(rules, "qz7vbn3k") {
		t.Error("a password nobody uses is refused")
	}
	for _, password := range []string{"sunshine", "SunShine", "password1", " password1 ", "\tPassword1\n", "      1qaz2wsx3edc4rfv      "} {
		if passes(rules, password) {
			t.Errorf("%q passes", password)
		}
	}
}

func TestAPasswordMadeUpOfTheUsersOrTheSitesWordsIsRefused(t *testing.T) {
	rules := rulesFor("Keyring Example", nil, []string{"Taylor Otwell", "tayotw@example.com"}, false)

	for _, password := range []string{"taylor otwell keyring", "TaylorOtwell-Taylor", "tayotw.keyring.example", "keyring example 2026!!", "keyringkeyringkeyring"} {
		if passes(rules, password) {
			t.Errorf("%q passes", password)
		}
	}
	for _, password := range []string{"a long passphrase for me", "otwell is my long passphrase", "taylor rides a blue bicycle", "keyring was here for ages", "a tailor made long passphrase"} {
		if !passes(rules, password) {
			t.Errorf("%q is refused with %q", password, failuresOf(rules, password))
		}
	}
}

func TestShortWordsDontCountButAWholeNameOfTheAppsDoesFromThree(t *testing.T) {
	short := rulesFor("Keyring", nil, []string{"Jo", "jr@example.com"}, false)
	if !passes(short, "jr jo jr jo jr jo jr jo") {
		t.Error("words under four characters were counted")
	}

	named := rulesFor("My App", nil, nil, false)
	for password, want := range map[string]bool{
		"myapp myapp myapp": false, "MyApp2026MyApp2026": false, "my-app my.app my app": false,
		"my my my my app app app": true, "i work at My App now": true,
	} {
		if passes(named, password) != want {
			t.Errorf("My App: %q passing is %v", password, !want)
		}
	}

	ibm := rulesFor("IBM", []string{"HP", "Box Drive"}, []string{"Amy Lee", "amy@abc.example"}, false)
	for password, want := range map[string]bool{
		"ibm ibm ibm ibm ibm": false, "I.B.M. I.B.M. I.B.M.": false, "boxdrive boxdrive": false,
		"hp hp hp hp hp hp hp hp": true, "box box box box box": true, "amy lee amy lee abc": true,
	} {
		if passes(ibm, password) != want {
			t.Errorf("IBM: %q passing is %v", password, !want)
		}
	}
}

func TestTheOrganisationInAnAddressCountsUnlessAnyoneCanHaveOneThere(t *testing.T) {
	for _, test := range []struct {
		email, password string
		passes          bool
	}{
		{"taylor@megacorp.example", "megacorp megacorp", false},
		{"taylor@MegaCorp.example", "MEGACORP-TAYLOR-2026", false},
		{"taylor@mail.megacorp.example", "megacorp megacorp", true},
		{"taylor@mega-widgets.example", "widgets mega widgets", false},
		{"taylor@megacorp.example", "example example example", true},
		{"taylor@gmail.com", "gmail gmail gmail gmail", true},
		{"taylor@yahoo.co.uk", "yahoo yahoo yahoo yahoo", true},
		{"taylor@abc.example", "abc abc abc abc abc abc", true},
	} {
		if got := passes(rulesFor("Keyring", nil, []string{"Taylor", test.email}, true), test.password); got != test.passes {
			t.Errorf("%s: %q passing is %v", test.email, test.password, got)
		}
	}
}

func TestLookAlikeCharactersReadAsTheirLetters(t *testing.T) {
	rules := rulesFor("Keyring Example", []string{"Cash Desk"}, []string{"Taylor Otwell", "tayotw@megacorp.example"}, false)

	for _, password := range []string{"k3yr1ng 3x4mpl3 k3yr1ng", "K3YRLNG-K3YRLNG-K3YRLNG", "0tw3ll 7@yl0r 0tw3ll", "7ay07w.m3g4c0rp.7ay07w", "ca$h d35k c4$hd35k", "keyring2026example1999"} {
		if passes(rules, password) {
			t.Errorf("%q passes", password)
		}
	}
	for _, password := range []string{"k3yr1ng was here for ages", "4 l0ng p455phr453 f0r m3"} {
		if !passes(rules, password) {
			t.Errorf("%q is refused with %q", password, failuresOf(rules, password))
		}
	}
	if lili := rulesFor("Keyring", nil, []string{"Lili", "lili@example.com"}, false); !passes(lili, "a million reasons to stay") {
		t.Error("a name of 1s and ls refused a password that has some")
	}
}

func TestAnyCompositionPassesAndAnApplicationCanAskForMoreLength(t *testing.T) {
	rules := rulesFor("Keyring", nil, nil, false)

	for _, password := range []string{"  . , ; : ! ? - _  ", "!?.,;:-_()[]{}<>", "alllowercaselettersonly", "1357924680135792468", "пароль из многих слов", "🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑🔑"} {
		if !passes(rules, password) {
			t.Errorf("%q is refused with %q", password, failuresOf(rules, password))
		}
	}

	longer := rules.AtLeast(20)
	if passes(longer, "a long passphrase") || !passes(longer, "a long passphrase for me") {
		t.Error("asking for twenty characters didn't count them")
	}
}

func TestTheBreachCheckRunsInProductionUnlessToldOtherwise(t *testing.T) {
	settings := configFromEnv(config.NewEnv(nil)).Passwords
	check := func(production bool) breachCheck {
		return passwordRulesUnder(settings, "Keyring", production, false).breach
	}

	if check(false) != noBreachCheck || check(true) != lenientBreachCheck {
		t.Error("with Uncompromised unset, the check isn't Laravel's in production alone")
	}

	settings.RefuseUnchecked = true
	if check(true) != strictBreachCheck {
		t.Error("RefuseUnchecked in production isn't Keyring's own check")
	}

	off := false
	settings.Uncompromised = &off
	if check(true) != noBreachCheck {
		t.Error("Uncompromised off still checks in production")
	}

	on := true
	settings.Uncompromised = &on
	if check(false) != strictBreachCheck {
		t.Error("Uncompromised on doesn't check outside production")
	}
}

func TestABcryptPasswordTooLongOrWithANulIsUnhashable(t *testing.T) {
	if unhashable(strings.Repeat("a", 72)) != "" || unhashable(strings.Repeat("é", 36)) != "" {
		t.Error("72 bytes are refused")
	}
	if unhashable(strings.Repeat("a", 73)) != tooLongMessage || unhashable(strings.Repeat("é", 37)) != tooLongMessage {
		t.Error("73 bytes are taken")
	}
	if unhashable("a\x00b") != nullByteMessage {
		t.Error("a NUL is taken")
	}
}

// A breach check under a deadline, as an action run under the owner's lock
// has, waits for Have I Been Pwned only as long as leaves the action a
// second to save: a check that runs out is one it couldn't ask, as
// Laravel's is after its 30 seconds.
func TestABreachCheckFitsItsWaitToTheDeadline(t *testing.T) {
	if got := breachTimeout(context.Background(), 30*time.Second); got != 30*time.Second {
		t.Errorf("with no deadline it waits %s, want its own 30s", got)
	}

	ctx, cancel := underOwnerLock(context.Background(), time.Now())
	defer cancel()
	if got := breachTimeout(ctx, 30*time.Second); got > holdOwnerFor-actionLeeway-breachLeeway || got < holdOwnerFor-actionLeeway-breachLeeway-time.Second {
		t.Errorf("under the owner's lock it waits %s, want about %s", got, holdOwnerFor-actionLeeway-breachLeeway)
	}
	if got := breachTimeout(ctx, time.Second); got != time.Second {
		t.Errorf("a shorter wait of its own is %s, want 1s", got)
	}

	spent, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if got := breachTimeout(spent, 30*time.Second); got <= 0 || got > time.Millisecond {
		t.Errorf("past the deadline it waits %s, want a moment, not forever", got)
	}
}

// Profile is embedded by pointer in embeddingUser, as a model can embed
// columns it shares with others.
type Profile struct {
	Username string
}

type embeddingUser struct {
	ID int64
	*Profile
}

func TestAColumnThroughANilEmbeddedPointerIsThereAndEmpty(t *testing.T) {
	text, ok := columnText(&embeddingUser{ID: 1}, "username")
	if text != "" || !ok {
		t.Errorf("columnText = %q, %v, want \"\", true", text, ok)
	}

	text, ok = columnText(&embeddingUser{ID: 1, Profile: &Profile{Username: "ada"}}, "username")
	if text != "ada" || !ok {
		t.Errorf("columnText = %q, %v, want \"ada\", true", text, ok)
	}
}
