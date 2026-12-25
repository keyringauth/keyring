package keyring

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestCodesHaveTheirLengthWithZerosKept(t *testing.T) {
	t.Parallel()

	seen := map[byte]bool{}
	for range 500 {
		code := generateCode(8)
		if !regexp.MustCompile(`^\d{8}$`).MatchString(code) {
			t.Fatalf("%q isn't eight digits", code)
		}
		seen[code[0]] = true
	}
	// Five hundred codes start with every digit, a zero among them.
	if len(seen) != 10 {
		t.Errorf("the codes started with %d digits, want all ten", len(seen))
	}
	if code := generateCode(18); len(code) != 18 {
		t.Errorf("an 18 digit code is %q", code)
	}
}

func TestCodesAreThePHPPackagesKeyedHashOfTheFactorAndTheCode(t *testing.T) {
	t.Parallel()

	// hash_hmac('sha256', 'email-code|01234567', hash_hkdf('sha256',
	// str_repeat("\x07", 32), 32, 'keyring:one-time-codes'))
	hashed, err := keyedHash([]byte(strings.Repeat("\x07", 32)), oneTimeCodes, "email-code|01234567")
	if err != nil || hashed != "3b1d54d25033f841741d0f4807c7642497d825aedb488180a4ed150301da36f7" {
		t.Errorf("the hash is %s, %v", hashed, err)
	}
}

func TestTheSentCodeIsKeptAsThePHPPackagesJSONUnderItsKeys(t *testing.T) {
	t.Parallel()

	// sha1('attempt|email-code|abc'), as SentCodes::key() hashes an owner.
	if got := codeKey("sent", attemptCodes("email-code", "abc")); got != "keyring:sent:8df3341b7bdd5612b2c56a4caa1dfc7b8f541ca6" {
		t.Errorf("the key is %s", got)
	}
	if got := enrollmentCodes("text", `App\Models\User:7`); got != `enrollment|text|App\Models\User:7` {
		t.Errorf("an enrollment's owner is %s", got)
	}

	sentFor := "01j/x"
	// json_encode(['hash' => 'ab', 'expires_at' => 1700000000, 'for' => '01j/x'])
	encoded, err := phpJSON(Meta{{"hash", "ab"}, {"expires_at", int64(1700000000)}, {"for", &sentFor}})
	if err != nil || encoded != `{"hash":"ab","expires_at":1700000000,"for":"01j\/x"}` {
		t.Errorf("the code is kept as %s, %v", encoded, err)
	}
}

func TestAnAddressIsHintedAtByItsFirstCharacterAndDomain(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]string{
		"taylor@example.com": "t•••@example.com",
		"élan@example.com":   "é•••@example.com",
		"nobody":             "n•••@",
		"":                   "•••@",
	} {
		if got := maskAddress(address); got != want {
			t.Errorf("%q is hinted at as %q, want %q", address, got, want)
		}
	}
}

func TestCodesTooShortOrTooLongLivedAreRefused(t *testing.T) {
	t.Parallel()

	for _, settings := range []codeSettings{
		{key: "short", length: 5, ttl: time.Minute, maxGuesses: 5},
		{key: "long", length: 19, ttl: time.Minute, maxGuesses: 5},
		{key: "lasting", length: 8, ttl: 11 * time.Minute, maxGuesses: 5},
		{key: "instant", length: 8, ttl: 0, maxGuesses: 5},
		{key: "guessless", length: 8, ttl: time.Minute, maxGuesses: 0},
	} {
		if problems := settings.check(); len(problems) != 1 || !strings.Contains(problems[0], "["+settings.key+"]") {
			t.Errorf("%s: %q", settings.key, problems)
		}
	}
	if problems := (codeSettings{key: "fine", length: 6, ttl: LongestCodeLife, maxGuesses: 1}).check(); problems != nil {
		t.Errorf("six digits for ten minutes were refused: %q", problems)
	}
}

func TestACodeFactorsZerosAreTheDefaults(t *testing.T) {
	t.Parallel()

	settings := CodeFactor[struct{}]{Key: "sms", DefaultName: "Text message"}.settings()
	if settings.length != 8 || settings.ttl != 10*time.Minute || settings.maxGuesses != 5 || !settings.multiple || fmt.Sprint(settings.categories) != "[possession]" {
		t.Errorf("the defaults are %+v", settings)
	}

	settings = CodeFactor[struct{}]{Key: "sms", Length: 6, SentToAnAddress: true, OnePerUser: true}.settings()
	if settings.length != 6 || settings.multiple || fmt.Sprint(settings.categories) != "[address]" {
		t.Errorf("the factor's own are %+v", settings)
	}
}

func TestAStepToAnAddressOfItsOwnIsGuardedAsAFactorAndAnEmailedCodeIsnt(t *testing.T) {
	t.Parallel()

	cfg := Config{Factors: Factors{EmailCodes: EmailCodesAsExtraStep()}}
	cfg.codeFactors = []codeSettings{
		CodeFactor[struct{}]{Key: "text", SentToAnAddress: true}.settings(),
		CodeFactor[struct{}]{Key: "token"}.settings(),
	}

	for factor, want := range map[string][2]bool{
		// isFactorKey, addsLikeAFactor
		"email-code": {false, false},
		"text":       {false, true},
		"token":      {true, true},
		"totp":       {true, true},
		"recovery":   {false, false},
	} {
		if got := [2]bool{isFactorKey(cfg, factor), addsLikeAFactor(cfg, factor)}; got != want {
			t.Errorf("%s is %v, want %v", factor, got, want)
		}
	}

	text := authenticator{Factor: "text", proves: []string{address}}
	email := authenticator{Factor: "email-code", proves: []string{address}}
	if !text.bringsItsOwnAddress() || email.bringsItsOwnAddress() {
		t.Error("only the step of the application's own brings its own address")
	}
	if cfg.multiple("email-code") || !cfg.multiple("text") || cfg.multiple("recovery") || !cfg.multiple("totp") {
		t.Error("an emailed code and recovery codes are one per user, and the rest as many as they like")
	}
	if _, known := (Config{}).categoriesOf("email-code"); known {
		t.Error("emailed codes are known with them off")
	}
}

func TestTheCodeEmailHasTheCodeAsOneRunOfDigitsBesideTheWordCode(t *testing.T) {
	t.Parallel()

	message := VerificationCode{Code: "01234567", Minutes: 10}.Build(t.Context())
	if message.Subject != "Your verification code" || !strings.Contains(message.Text, "Your verification code is 01234567\n") || !strings.Contains(message.HTML, "<p>Your verification code is 01234567</p>") {
		t.Errorf("the email is %+v", message)
	}
	if !strings.Contains(message.Text, "It expires in 10 minutes.") || !strings.Contains(message.Text, "If you didn't try to sign in") {
		t.Errorf("the email says %q", message.Text)
	}

	enrolling := VerificationCode{Code: "012345678", Minutes: 5, Enrolling: true, Contact: "help@example.test"}.Build(t.Context())
	if !strings.Contains(enrolling.Text, "Your verification code is 012345678\n") || !strings.Contains(enrolling.Text, "add this email as a sign-in method") || !strings.Contains(enrolling.HTML, "mailto:help@example.test") {
		t.Errorf("the email is %+v", enrolling)
	}

	signingIn := VerificationCode{Code: "01234567", Minutes: 10, SigningIn: true}.Build(t.Context())
	if !strings.Contains(signingIn.Text, "you can ignore this email. Nobody can sign in without this code.") || strings.Contains(signingIn.Text, "know your password") {
		t.Errorf("the sign-in email says %q", signingIn.Text)
	}

	// Someone with no password is told to sign the other sessions out,
	// unless the code signs in, whose line comes first.
	withoutPassword := VerificationCode{Code: "01234567", Minutes: 10, Enrolling: true, WithoutPassword: true}.Build(t.Context())
	if !strings.Contains(withoutPassword.Text, "Please sign out of your other sessions and check your sign-in methods.") || strings.Contains(withoutPassword.Text, "password") {
		t.Errorf("the email to someone with no password says %q", withoutPassword.Text)
	}
	if both := (VerificationCode{Code: "01234567", Minutes: 10, SigningIn: true, WithoutPassword: true}).Build(t.Context()); !strings.Contains(both.Text, "you can ignore this email") {
		t.Errorf("the sign-in email to someone with no password says %q", both.Text)
	}

	// Neither the code nor a recipient's secret reaches a log.
	secret := "+44 7700 900000"
	for _, printed := range []string{
		fmt.Sprintf("%v %+v %#v", VerificationCode{Code: "01234567"}, VerificationCode{Code: "01234567"}, VerificationCode{Code: "01234567"}),
		fmt.Sprintf("%v %+v %#v", CodeRecipient{Secret: &secret}, CodeRecipient{Secret: &secret}, CodeRecipient{Secret: &secret}),
		fmt.Sprintf("%v %+v %#v", NewCodeAuthenticator{Secret: &secret}, NewCodeAuthenticator{Secret: &secret}, NewCodeAuthenticator{Secret: &secret}),
	} {
		if strings.Contains(printed, "01234567") || strings.Contains(printed, secret) {
			t.Errorf("printed: %s", printed)
		}
	}
}

func TestACodeFactorOfTheApplicationsOwnIsRefusedWhereItCantWork(t *testing.T) {
	t.Parallel()

	type user struct{}
	var sender SendsCodes[user]
	cfg := Config{Limits: Limits{Codes: 3, CodesPer: time.Minute}}

	for _, test := range []struct {
		factors []CodeFactor[user]
		says    string
	}{
		{[]CodeFactor[user]{{Key: "SMS", DefaultName: "Text", Sender: sender}}, "lowercase letters"},
		{[]CodeFactor[user]{{Key: "", DefaultName: "Text", Sender: sender}}, "lowercase letters"},
		{[]CodeFactor[user]{{Key: "totp", DefaultName: "Text", Sender: sender}}, "one of Keyring's own"},
		{[]CodeFactor[user]{{Key: "challenge", DefaultName: "Text", Sender: sender}}, "one of Keyring's own"},
		{[]CodeFactor[user]{{Key: "sms", DefaultName: "Text"}}, "no Sender"},
		{[]CodeFactor[user]{{Key: "sms", Sender: sender}}, "no DefaultName"},
		{[]CodeFactor[user]{{Key: "sms", DefaultName: "Text", Sender: sender}, {Key: "sms", DefaultName: "Text", Sender: sender}}, "twice"},
		{[]CodeFactor[user]{{Key: "sms", DefaultName: "Text", Sender: sender, Length: 4}}, "shorter than 6"},
	} {
		err := checkCodeFactors(cfg, test.factors)
		if err == nil || !strings.Contains(err.Error(), test.says) {
			t.Errorf("%+v: %v, want it to say %q", test.factors, err, test.says)
		}
	}

	if err := checkCodeFactors(Config{Factors: Factors{EmailCodes: EmailCodesAsExtraStep()}}, []CodeFactor[user]{}); err == nil || !strings.Contains(err.Error(), "Limits.Codes") {
		t.Errorf("no codes a period were taken: %v", err)
	}
	off := Config{Factors: Factors{EmailCodes: EmailCodesAsExtraStep()}, Limits: cfg.Limits, Notifications: Notifications{Off: []string{"verification_code"}}}
	if err := checkCodeFactors[user](off, nil); err == nil || !strings.Contains(err.Error(), "verification_code") {
		t.Errorf("emailed codes without their email were taken: %v", err)
	}
	if err := checkCodeFactors[user](cfg, nil); err != nil {
		t.Errorf("no code factors were refused: %v", err)
	}
}
