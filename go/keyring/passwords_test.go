package keyring_test

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/db/postgres"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// breached is a password the tests' Have I Been Pwned lists, and its
// SHA-1's first five characters and the rest.
const breached = "a long passphrase that leaked"

func rangeOf(password string) (string, string) {
	sum := sha1.Sum([]byte(password))
	hashed := strings.ToUpper(hex.EncodeToString(sum[:]))

	return hashed[:5], hashed[5:]
}

// checking is an application whose new passwords are looked for in Have I
// Been Pwned's breaches, faked, refusing one it couldn't ask about when
// strict.
func checking(t testing.TB, strict bool) (*laraveltest.Client, *httpclienttest.Fake) {
	t.Helper()

	on := true
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Passwords.Uncompromised = &on
		cfg.Passwords.RefuseUnchecked = strict
	}))

	return client, httpclienttest.New(client).PreventStrayRequests()
}

// refusals are the messages the rules for a new user refuse password with,
// confirmed.
func refusals(t testing.TB, client *laraveltest.Client, password string) []string {
	t.Helper()

	rules, err := keyring.From[user](client.Context()).PasswordRules(client.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rules.Check(client.Context(), map[string]any{"password": password, "password_confirmation": password})
	if err == nil {
		return nil
	}
	invalid, ok := errors.AsType[*web.InputError](err)
	if !ok {
		t.Fatalf("the password was refused with %v", err)
	}

	return invalid.Fields.Messages("password")
}

// padded is a range as Have I Been Pwned answers it with Add-Padding: the
// hashes it knows of, and made-up ones with a count of zero.
func padded(lines ...string) string {
	return strings.Join(append(lines, "0000000000000000000000000000000000A:0", "0000000000000000000000000000000000B:0"), "\r\n")
}

func TestABreachedPasswordIsRefusedAndOnlyFiveCharactersOfItsHashAreSent(t *testing.T) {
	parallel(t)

	for _, strict := range []bool{false, true} {
		client, fake := checking(t, strict)
		prefix, suffix := rangeOf(breached)
		_, otherSuffix := rangeOf("a long passphrase of my own")
		fake.Respond("api.pwnedpasswords.com/range/*", httpclienttest.Text(padded(suffix+":3", otherSuffix[:34]+"F:0")))

		if got := refusals(t, client, breached); !slices.Equal(got, []string{"The given password has appeared in a data leak. Please choose a different password."}) {
			t.Errorf("strict %v: a breached password is refused with %q", strict, got)
		}
		fake.AssertSent(func(req *httpclienttest.Request) bool {
			return req.URL == "https://api.pwnedpasswords.com/range/"+prefix && req.HasHeader("Add-Padding", "true")
		})
	}
}

func TestAPasswordThePaddingCountsZeroIsntBreached(t *testing.T) {
	parallel(t)

	for _, strict := range []bool{false, true} {
		client, fake := checking(t, strict)
		_, suffix := rangeOf("a long passphrase of my own")
		fake.Respond("api.pwnedpasswords.com/*", httpclienttest.Text(padded(suffix+":0")))

		if got := refusals(t, client, "a long passphrase of my own"); got != nil {
			t.Errorf("strict %v: a password with a count of zero is refused with %q", strict, got)
		}
	}
}

func TestLaravelsCheckLetsAPasswordThroughWhenHaveIBeenPwnedCantBeAsked(t *testing.T) {
	parallel(t)

	for name, answer := range map[string]httpclienttest.Answer{
		"unreachable": httpclienttest.FailedConnection(),
		"failing":     httpclienttest.Status(503),
		"nonsense":    httpclienttest.Text("<html>maintenance</html>"),
	} {
		client, fake := checking(t, false)
		fake.Respond("api.pwnedpasswords.com/*", answer)

		if got := refusals(t, client, breached); got != nil {
			t.Errorf("%s: the password is refused with %q", name, got)
		}
	}
}

func TestRefuseUncheckedRefusesAPasswordHaveIBeenPwnedCouldntBeAskedAbout(t *testing.T) {
	parallel(t)

	const unchecked = "We couldn't check that password against known data breaches just now. Please try again in a moment."

	for name, answer := range map[string]httpclienttest.Answer{
		"unreachable": httpclienttest.FailedConnection(),
		"failing":     httpclienttest.Status(503),
		"nonsense":    httpclienttest.Text("<html>maintenance</html>"),
		// Elsewhere, which it doesn't follow.
		"a redirect": httpclienttest.Status(302).WithHeader("Location", "https://evil.example/range"),
	} {
		client, fake := checking(t, true)
		fake.Respond("api.pwnedpasswords.com/*", answer).Respond("evil.example/*", httpclienttest.Text(padded()))

		if got := refusals(t, client, breached); !slices.Equal(got, []string{unchecked}) {
			t.Errorf("%s: the password is refused with %q", name, got)
		}
		fake.AssertNotSent(func(req *httpclienttest.Request) bool { return strings.Contains(req.URL, "evil.example") })
	}
}

func TestAPasswordTooShortToBeTakenIsntSent(t *testing.T) {
	parallel(t)

	client, fake := checking(t, true)

	if got := refusals(t, client, "short"); !slices.Equal(got, []string{"The password field must be at least 15 characters."}) {
		t.Errorf("a short password is refused with %q", got)
	}
	fake.AssertNothingSent()
}

func TestOutsideProductionNoPasswordIsSentByDefault(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	fake := httpclienttest.New(client).PreventStrayRequests()

	if got := refusals(t, client, breached); got != nil {
		t.Errorf("the password is refused with %q", got)
	}
	fake.AssertNothingSent()
}

func TestAUsersRulesCountTheirWordsAndTheirSecondFactor(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "morgan@fairweather.example")
	k := keyring.From[user](client.Context())
	found, err := auth.ModelUsers[user]{}.Find(client.Context(), strconv.FormatInt(id, 10))
	if err != nil || found == nil {
		t.Fatal(found, err)
	}

	rules, err := k.PasswordRules(client.Context(), found)
	if err != nil {
		t.Fatal(err)
	}
	if rules.MinLength() != 15 {
		t.Errorf("without a second factor a password needs %d characters, want 15", rules.MinLength())
	}
	for _, password := range []string{"Taylor Fairweather 2026", "morgan morgan morgan 99"} {
		if _, err := rules.Check(client.Context(), map[string]any{"password": password, "password_confirmation": password}); err == nil {
			t.Errorf("%q, made of the user's name and address, passes", password)
		}
	}

	addApp(t, client, id, appSecret, "sha1")
	rules, err = k.PasswordRules(client.Context(), found)
	if err != nil {
		t.Fatal(err)
	}
	if rules.MinLength() != 8 {
		t.Errorf("with a second factor a password needs %d characters, want 8", rules.MinLength())
	}
	if _, err := rules.Check(client.Context(), map[string]any{"password": "qz7vbn3k9x", "password_confirmation": "qz7vbn3k9x"}); err != nil {
		t.Errorf("a ten character password is refused: %v", err)
	}
}

// member is a user who signs in with a handle of their own, kept in the
// users table's name column, and has no Name of the kind Keyring reads.
type member struct {
	ID              int64
	Handle          string `db:"name"`
	Email           string
	EmailVerifiedAt *time.Time
	Password        *string
	RememberToken   *string
	CreatedAt       *time.Time
	UpdatedAt       *time.Time
}

func (member) TableName() string {
	return "users"
}

func (u member) AuthIdentifier() string { return strconv.FormatInt(u.ID, 10) }

func (u member) AuthPassword() string { return textOf(u.Password) }

func (u member) AuthRememberToken() string { return textOf(u.RememberToken) }

func (u member) HasVerifiedEmail() bool { return u.EmailVerifiedAt != nil }

func (u member) EmailForVerification() string { return u.Email }

func TestAUsersRulesCountTheUsernameTheySignInWith(t *testing.T) {
	parallel(t)

	database := os.Getenv("KEYRING_TEST_DATABASE_URL")
	if database == "" {
		database = "sqlite::memory:"
	}
	client := laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver, postgres.Driver},
		Packages: []laravel.Package{keyring.New[member](func(cfg *keyring.Config) { cfg.Username = "name" })},
		Migrations: []db.Migration{
			{Name: "0001_01_01_000000_create_users_table", Run: createUsersTable},
			{Name: "0001_01_01_000003_create_password_reset_tokens_table", Run: createPasswordResetTokensTable},
		},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": database, "BCRYPT_ROUNDS": "4"}), laraveltest.RefreshDatabase)
	id, err := db.Table("users").InsertGetID(client.Context(), db.Values{"name": "zephyrquill", "email": "morgan@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	found, err := auth.ModelUsers[member]{}.Find(client.Context(), strconv.FormatInt(id, 10))
	if err != nil || found == nil {
		t.Fatal(found, err)
	}

	rules, err := keyring.From[member](client.Context()).PasswordRules(client.Context(), found)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rules.Check(client.Context(), map[string]any{"password": "zephyrquill zephyrquill 77", "password_confirmation": "zephyrquill zephyrquill 77"}); err == nil {
		t.Error("a password made of the username the user signs in with passes")
	}
}

func TestRegisterRefusesAPasswordMinimumUnderEight(t *testing.T) {
	parallel(t)

	for name, configure := range map[string]func(cfg *keyring.Config){
		"with":    func(cfg *keyring.Config) { cfg.Passwords.MinWithMFA = 7 },
		"without": func(cfg *keyring.Config) { cfg.Passwords.MinWithoutMFA = 4 },
	} {
		err := registerError(t, keyring.New[user](configure))
		if err == nil || !strings.Contains(err.Error(), "A password needs at least 8 characters") {
			t.Errorf("%s a second factor: Register answered %v", name, err)
		}
	}
}

// registerError is what Register answers Keyring with.
func registerError(t testing.TB, k *keyring.Keyring[user]) error {
	t.Helper()

	_, err := laravel.New(laravel.Options{Packages: []laravel.Package{k}})

	return err
}

// passwordForm is a form whose password is checked with Keyring's rules.
type passwordForm struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

func (f *passwordForm) Rules(r *web.Request) (validation.Rules, error) {
	rules, err := keyring.From[user](r).PasswordRules(r, nil)
	if err != nil {
		return validation.Rules{}, err
	}

	return validation.For(f, rule.Field(&f.Password, rules.Context(f.Name))), nil
}

func TestTheRulesCheckAFormsPasswordAndItsConfirmationAsARule(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/choose", func(r *web.Request) *web.Response {
			if _, err := r.Validate[passwordForm](); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	b := browser(client, "Browser 1")

	b.PostJSON("/choose", map[string]any{"name": "Jordan Rivers", "password": "short", "password_confirmation": "shorter"}).
		AssertUnprocessable().
		AssertExactJSON(map[string]any{
			"message": "The password field confirmation does not match. (and 1 more error)",
			"errors": map[string]any{"password": []any{
				"The password field confirmation does not match.",
				"The password field must be at least 15 characters.",
			}},
		})
	b.PostJSON("/choose", map[string]any{"name": "Jordan Rivers"}).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{"The password field is required."})
	b.PostJSON("/choose", map[string]any{"name": "Jordan Rivers", "password": "jordan-rivers-2026", "password_confirmation": "jordan-rivers-2026"}).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{"Your password can't be made up of your name, your email address or the name of this site. Add some words of your own."})
	b.PostJSON("/choose", map[string]any{"name": "Jordan Rivers", "password": "jordan rides a blue bicycle", "password_confirmation": "jordan rides a blue bicycle"}).
		AssertNoContent()
}
