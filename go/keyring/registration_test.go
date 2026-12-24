package keyring_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/migrations"
)

// Registering, through an action like the PHP package's CreateNewUser stub.

// newcomer is the password the tests' new users choose.
const newcomer = "violet hammock gravel tundra"

// registrar is the tests' registration, as the contract app's: a name, an
// address and a password checked with Keyring's rules, unless lax, which
// leaves the password to Keyring. create, when set, creates the user in
// its place.
type registrar struct {
	lax    bool
	create func(ctx context.Context, input map[string]any) (*user, error)
	// seen is the input Validate last returned.
	seen *map[string]any
}

type registrationForm struct {
	Name     string `json:"name"`
	Email    string `json:"email" transform:"lowercase"`
	Password string `json:"password"`
}

func (f *registrationForm) Rules(r *web.Request) (validation.Rules, error) {
	passwords, err := keyring.From[user](r).PasswordRules(r, nil)
	if err != nil {
		return validation.Rules{}, err
	}

	return validation.For(f,
		rule.Field(&f.Name, rule.Required, rule.Max(255)),
		rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255)),
		rule.Field(&f.Password, passwords.Context(f.Name, f.Email)),
	), nil
}

type laxForm struct {
	Name     string `json:"name"`
	Email    string `json:"email" transform:"lowercase"`
	Password string `json:"password"`
}

func (f *laxForm) Rules() validation.Rules {
	return validation.For(f, rule.Field(&f.Email, rule.Required, rule.Email))
}

func (a registrar) Validate(r *web.Request) (map[string]any, error) {
	var input map[string]any
	if a.lax {
		form, err := r.Validate[laxForm]()
		if err != nil {
			return nil, err
		}
		input = map[string]any{"name": form.Name, "email": form.Email, "password": form.Password}
	} else {
		form, err := r.Validate[registrationForm]()
		if err != nil {
			return nil, err
		}
		input = map[string]any{"name": form.Name, "email": form.Email, "password": form.Password}
	}
	if a.seen != nil {
		*a.seen = input
	}

	return input, nil
}

func (a registrar) Create(ctx context.Context, input map[string]any) (*user, error) {
	if a.create != nil {
		return a.create(ctx, input)
	}

	return insertUser(ctx, input)
}

// insertUser adds the user registering, their address not verified.
func insertUser(ctx context.Context, input map[string]any) (*user, error) {
	name, email, password := input["name"].(string), input["email"].(string), input["password"].(string)
	hashed, err := hash.Make(ctx, password)
	if err != nil {
		return nil, err
	}
	now := date.Now(ctx).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(ctx, db.Values{"name": name, "email": email, "password": hashed, "created_at": now, "updated_at": now})
	if err != nil {
		return nil, err
	}

	return &user{ID: id, Name: name, Email: email, Password: &hashed, CreatedAt: &now, UpdatedAt: &now}, nil
}

// registering is Keyring with registration and email verification on,
// registering with the action.
func registering(action registrar, configure ...func(cfg *keyring.Config)) *keyring.Keyring[user] {
	return quick(append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.Features.Registration = true
		cfg.Features.EmailVerification = true
	}}, configure...)...).CreateUsersWith(action)
}

// revealing has the form say when an address is taken.
func revealing(cfg *keyring.Config) {
	cfg.Registration.RevealTaken = true
}

// registration is the form for an address, with the newcomer's password.
func registration(email string) map[string]any {
	return map[string]any{"name": "Ada Example", "email": email, "password": newcomer, "password_confirmation": newcomer}
}

// verifiedAt is when the user with the address verified it, or nil.
func verifiedAt(t testing.TB, client *laraveltest.Client, email string) *string {
	t.Helper()

	type row struct {
		At *string `db:"at"`
	}
	found, err := db.SelectOne[row](client.Context(), "select cast(email_verified_at as "+textCast(client.Context())+") as at from users where email = ?", email)
	if err != nil {
		t.Fatal(err)
	}

	return found.At
}

// userCount is how many users have the address.
func userCount(t testing.TB, client *laraveltest.Client, email string) int {
	t.Helper()

	count, err := db.Table("users").Where("email", "=", email).Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return count
}

// verificationLinkIn is the path and query of the verification link in an
// email, or "".
func verificationLinkIn(email *mail.Email, root string) string {
	at := strings.Index(email.Text, "Verify Email Address: "+root)
	if at < 0 {
		return ""
	}
	link, _, _ := strings.Cut(email.Text[at+len("Verify Email Address: "+root):], "\n")

	return link
}

var linkShape = regexp.MustCompile(`^/email/verify/[0-9]+/[0-9a-f]{40}\?expires=[0-9]+&signature=[0-9a-f]{64}$`)

func TestANewAddressIsReceivedMailedALinkAndCantSignInUntilItsFollowed(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	events := eventtest.New(client, eventtest.Only(keyring.Registered[user]{}))
	b := browser(client, "Browser 1")

	b.PostJSON("/register", registration("ada@example.test")).AssertOK().AssertExactJSON(map[string]any{
		"status":   "registration-received",
		"message":  "Thanks for registering. We've emailed that address with what to do next.",
		"page":     "login",
		"redirect": site("/login"),
	})

	if signedIn(t, b) {
		t.Error("registering signed the browser in")
	}
	if userCount(t, client, "ada@example.test") != 1 || verifiedAt(t, client, "ada@example.test") != nil {
		t.Error("the user wasn't created with an address to verify")
	}
	events.AssertDispatchedTimes[keyring.Registered[user]](1)

	sent := sentTo(fake, "ada@example.test")
	if len(sent) != 1 || sent[0].Subject != "Verify your email address" {
		t.Fatalf("the address was sent %v, want its verification link", sent)
	}
	link := verificationLinkIn(sent[0], appURL(client))
	if !linkShape.MatchString(link) {
		t.Fatalf("the link is %q", link)
	}
	if want := "expires=" + strconv.FormatInt(client.Now().Add(time.Hour).Unix(), 10); !strings.Contains(link, want) {
		t.Errorf("the link %q isn't good for an hour (%s)", link, want)
	}
	if !strings.Contains(sent[0].Text, "If you did not create an account, no further action is required.") {
		t.Errorf("the email says %q", sent[0].Text)
	}

	// A right password tells nobody the address was free.
	signIn(browser(client, "Browser 2"), "ada@example.test", newcomer).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"These credentials do not match our records."})
}

func TestATakenAddressGetsTheSameAnswerAndIsMailedThatSomeoneTried(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/register", registration("Taylor@Example.test")).AssertOK().
		AssertJSONPath("status", "registration-received")

	if userCount(t, client, "taylor@example.test") != 1 {
		t.Error("another account was made with the address")
	}
	sent := sentTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("%d emails were sent, want the note that someone tried", len(sent))
	}
	root := appURL(client)
	if sent[0].Subject != "You already have an account" || sent[0].Text != "Someone tried to create an account with this email address. It already has one, so nothing was created or changed.\n\n"+
		"Sign in: "+root+"/login\n\nIf this wasn't you, you can ignore this email." {
		t.Errorf("the email is %q: %q", sent[0].Subject, sent[0].Text)
	}

	// The account it has is as it was.
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()
}

func TestTheNoteToATakenAddressLinksToResetThePasswordWhereThereIsOne(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}), webRoutes(func(route *routing.Router) {
		route.Get("/forgot-password", ok).Name("password.request")
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()

	sent := sentTo(fake, "taylor@example.test")
	if len(sent) != 1 || !strings.Contains(sent[0].Text, "\n\nForgotten your password? Reset it here: "+appURL(client)+"/forgot-password\n\n") {
		t.Errorf("the email is %v", sent)
	}
}

func TestAnAddressRegisteredTwiceBeforeItsVerifiedIsMailedAnotherLink(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}))
	fake := mailtest.New(client)

	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK()
	again := registration("ada@example.test")
	again["password"], again["password_confirmation"] = "another long passphrase here", "another long passphrase here"
	browser(client, "Browser 2").PostJSON("/register", again).AssertOK()

	sent := sentTo(fake, "ada@example.test")
	if len(sent) != 2 || verificationLinkIn(sent[1], appURL(client)) == "" {
		t.Fatalf("the address was sent %d emails, want a second link", len(sent))
	}
	if userCount(t, client, "ada@example.test") != 1 {
		t.Error("a second account was made")
	}
}

func TestEmailsToAnAddressAreCappedLikeAnyNotice(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, func(cfg *keyring.Config) { cfg.Limits.Notices = 2 }))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	for range 4 {
		browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK().
			AssertJSONPath("status", "registration-received")
	}

	if got := len(sentTo(fake, "taylor@example.test")); got != 2 {
		t.Errorf("%d emails were sent, want 2", got)
	}
}

func TestARefusedFormIsRefusedOnEachField(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}))
	fake := mailtest.New(client)

	browser(client, "Browser 1").PostJSON("/register", map[string]any{}).AssertUnprocessable().
		AssertJSONPath("errors.name", []any{"The name field is required."}).
		AssertJSONPath("errors.email", []any{"The email field is required."}).
		AssertJSONPath("errors.password", []any{"The password field is required."})

	fake.AssertNothingSent()
}

func TestAPasswordBcryptWouldCutShortIsRefusedWhateverTheActionsRules(t *testing.T) {
	parallel(t)

	for _, reveal := range []bool{false, true} {
		configure := func(cfg *keyring.Config) { cfg.Registration.RevealTaken = reveal }
		client := newApp(t, registering(registrar{lax: true}, configure))
		form := registration("ada@example.test")

		for _, password := range []string{strings.Repeat("x", 80), "a long passphrase\x00with a nul"} {
			form["password"] = password
			want := "The password is too long. It can take up 72 bytes: that's 72 plain letters, digits and symbols, and fewer with accented letters, other alphabets or emoji."
			if strings.Contains(password, "\x00") {
				want = "The password can't contain a null character."
			}
			browser(client, "Browser 1").PostJSON("/register", form).AssertUnprocessable().
				AssertJSONPath("errors.password", []any{want})
		}
		if userCount(t, client, "ada@example.test") != 0 {
			t.Error("the user was created")
		}
	}
}

func TestTheActionGetsThePasswordInNFC(t *testing.T) {
	parallel(t)

	var seen map[string]any
	client := newApp(t, registering(registrar{seen: &seen}))
	form := registration("ada@example.test")
	form["password"], form["password_confirmation"] = "café hammock gravel tundra", "café hammock gravel tundra"

	browser(client, "Browser 1").PostJSON("/register", form).AssertOK()

	if seen["password"] != "café hammock gravel tundra" {
		t.Errorf("the action got %q", seen["password"])
	}
}

func TestARefusedFormTakesTheTimeboxToo(t *testing.T) {
	client := newApp(t, registering(registrar{}, func(cfg *keyring.Config) { cfg.Timebox = 300 * time.Millisecond }))

	started := time.Now()
	browser(client, "Browser 1").PostJSON("/register", map[string]any{}).AssertUnprocessable()
	if took := time.Since(started); took < 300*time.Millisecond {
		t.Errorf("a refused form answered in %s, inside the timebox", took)
	}

	started = time.Now()
	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK()
	if took := time.Since(started); took < 300*time.Millisecond {
		t.Errorf("a new address answered in %s, inside the timebox", took)
	}
}

func TestAnActionThatFailsIsReportedAndAnsweredTheSame(t *testing.T) {
	parallel(t)

	failed := errors.New("the users table is on fire")
	client := newApp(t, registering(registrar{create: func(context.Context, map[string]any) (*user, error) { return nil, failed }}))
	fake := mailtest.New(client)

	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK().
		AssertJSONPath("status", "registration-received")

	client.AssertReported(failed)
	fake.AssertNothingSent()
}

func TestAUniqueViolationForAnAddressStillFreeIsAnErrorLikeAnyOther(t *testing.T) {
	parallel(t)

	// The action inserts another row with the address before its own, so
	// the index refuses the second, and both roll back: the address is
	// still free when Keyring looks again, so the violation was no race.
	clashing := registrar{create: func(ctx context.Context, input map[string]any) (*user, error) {
		if _, err := insertUser(ctx, map[string]any{"name": "Racer", "email": input["email"], "password": "anything at all"}); err != nil {
			return nil, err
		}

		return insertUser(ctx, input)
	}}

	t.Run("hidden", func(t *testing.T) {
		var violation atomic.Bool
		client := newApp(t, registering(clashing), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Errors.Report = func(_ context.Context, err error) {
				if db.IsUniqueViolation(err) {
					violation.Store(true)
				}
			}
		}))
		fake := mailtest.New(client)

		browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK().
			AssertJSONPath("status", "registration-received")

		// Reported, and answered the same with nothing sent, as the PHP
		// package answers anything create() throws.
		if !violation.Load() {
			t.Error("the unique violation wasn't reported")
		}
		if userCount(t, client, "ada@example.test") != 0 {
			t.Error("the clashing insert wasn't rolled back with the refused one")
		}
		fake.AssertNothingSent()
	})

	t.Run("revealed", func(t *testing.T) {
		client := newApp(t, registering(clashing, revealing))

		browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertInternalServerError()
	})
}

// takenRegistrar is the tests' registration, saying itself which addresses
// are taken (keyring.TakenAddresses).
type takenRegistrar struct {
	registrar
	taken func(ctx context.Context, email string) (bool, error)
}

func (a takenRegistrar) Taken(ctx context.Context, email string) (bool, error) {
	return a.taken(ctx, email)
}

func TestAnAddressTakenSinceItWasLookedForIsAnsweredAsTaken(t *testing.T) {
	parallel(t)

	// The first look says the address is free, as it would be if another
	// request registered it between the look and the insert, and the
	// users table's unique index refuses the insert. The second look sees
	// it.
	racing := func() takenRegistrar {
		looks := 0

		return takenRegistrar{taken: func(ctx context.Context, email string) (bool, error) {
			looks++
			if looks == 1 {
				return false, nil
			}

			return db.Table("users").Where("email", "=", email).Exists(ctx)
		}}
	}

	t.Run("hidden", func(t *testing.T) {
		client := newApp(t, registering(registrar{}).CreateUsersWith(racing()))
		fake := mailtest.New(client)
		createUser(t, client, "taylor@example.test")

		browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK().
			AssertJSONPath("status", "registration-received")

		// Answered like any address that's taken: the note that someone
		// tried, and nothing reported.
		client.AssertNothingReported()
		if userCount(t, client, "taylor@example.test") != 1 {
			t.Error("another account was made with the address")
		}
		if sent := sentTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].Subject != "You already have an account" {
			t.Errorf("the address was sent %v", sent)
		}
	})

	t.Run("revealed", func(t *testing.T) {
		client := newApp(t, registering(registrar{}, revealing).CreateUsersWith(racing()))
		createUser(t, client, "taylor@example.test")

		browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertUnprocessable().
			AssertJSONPath("errors.email", []any{"The email has already been taken."})
	})
}

func TestAnActionsOwnTakenAddressesAreTaken(t *testing.T) {
	parallel(t)

	reserved := takenRegistrar{taken: func(_ context.Context, email string) (bool, error) {
		return email == "reserved@example.test", nil
	}}

	t.Run("hidden", func(t *testing.T) {
		client := newApp(t, registering(registrar{}).CreateUsersWith(reserved))
		fake := mailtest.New(client)

		browser(client, "Browser 1").PostJSON("/register", registration("reserved@example.test")).AssertOK().
			AssertJSONPath("status", "registration-received")
		browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK().
			AssertJSONPath("status", "registration-received")

		if userCount(t, client, "reserved@example.test") != 0 || userCount(t, client, "ada@example.test") != 1 {
			t.Error("the action's taken address was registered, or a free one wasn't")
		}
		// No account holds the reserved address, so there's no address on
		// record to mail.
		if sent := sentTo(fake, "reserved@example.test"); len(sent) != 0 {
			t.Errorf("the reserved address was sent %v", sent)
		}
		if sent := sentTo(fake, "ada@example.test"); len(sent) != 1 {
			t.Errorf("the new address was sent %v, want its link", sent)
		}
	})

	t.Run("revealed", func(t *testing.T) {
		client := newApp(t, registering(registrar{}, revealing).CreateUsersWith(reserved))

		browser(client, "Browser 1").PostJSON("/register", registration("reserved@example.test")).AssertUnprocessable().
			AssertJSONPath("errors.email", []any{"The email has already been taken."})
	})
}

// foldedUsers find users by their address with its case and accents
// folded, as a MySQL collation such as utf8mb4_0900_ai_ci compares them.
type foldedUsers struct {
	auth.ModelUsers[user]
}

// folded is an address with its case and the tests' accents folded.
func folded(address string) string {
	return strings.NewReplacer("ä", "a", "é", "e").Replace(strings.ToLower(address))
}

func (u foldedUsers) FindForLogin(ctx context.Context, login string) (*user, error) {
	users, err := model.Query[user]().Get(ctx)
	if err != nil {
		return nil, err
	}
	for _, found := range users {
		if folded(found.Email) == folded(login) {
			return &found, nil
		}
	}

	return nil, nil
}

func TestATakenAddressIsMailedAtTheAddressItsAccountHasAndOnlyThat(t *testing.T) {
	parallel(t)

	foldedTaken := takenRegistrar{taken: func(ctx context.Context, email string) (bool, error) {
		found, err := foldedUsers{}.FindForLogin(ctx, email)

		return found != nil, err
	}}
	client := newApp(t, registering(registrar{}, func(cfg *keyring.Config) { cfg.Limits.Notices = 1 }).
		CreateUsersWith(foldedTaken).FindUsersWith(foldedUsers{}))
	fake := mailtest.New(client)
	createUser(t, client, "Victim@example.test")

	// An address the collation matches to the account's, which isn't the
	// account's: the typed mailbox mustn't learn the other is registered,
	// nor use up its allowance.
	browser(client, "Browser 1").PostJSON("/register", registration("victim@exämple.test")).AssertOK().
		AssertJSONPath("status", "registration-received")
	if len(fake.Emails()) != 0 {
		t.Fatalf("%d emails were sent for an address nobody has", len(fake.Emails()))
	}
	if total, err := db.Table("users").Count(client.Context()); err != nil || total != 1 {
		t.Errorf("the address was registered (%d users, %v)", total, err)
	}

	// The account's own, typed in another case, is mailed at the address
	// the account has.
	browser(client, "Browser 1").PostJSON("/register", registration("victim@example.test")).AssertOK()
	if sent := sentTo(fake, "Victim@example.test"); len(sent) != 1 || sent[0].Subject != "You already have an account" {
		t.Errorf("the account's address was sent %v", sent)
	}
	if len(fake.Emails()) != 1 {
		t.Errorf("%d emails were sent, want the one", len(fake.Emails()))
	}
}

func TestAnAccountWaitingForItsLinkIsFoundByItsAddressNotItsUsername(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, func(cfg *keyring.Config) { cfg.Username = "name" }))
	fake := mailtest.New(client)
	unverifiedUser(t, client, "ada@example.test")

	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK()

	sent := sentTo(fake, "ada@example.test")
	if len(sent) != 1 || verificationLinkIn(sent[0], appURL(client)) == "" {
		t.Errorf("the address was sent %v, want another verification link", sent)
	}
}

func TestATakenAddressTakesTheTimeboxToo(t *testing.T) {
	client := newApp(t, registering(registrar{}, func(cfg *keyring.Config) { cfg.Timebox = 300 * time.Millisecond }))
	createUser(t, client, "taylor@example.test")

	started := time.Now()
	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()
	if took := time.Since(started); took < 300*time.Millisecond {
		t.Errorf("a taken address answered in %s, inside the timebox", took)
	}
}

func TestAValidationErrorFromTheActionsCreateIsTheForms(t *testing.T) {
	parallel(t)

	refusing := registrar{create: func(context.Context, map[string]any) (*user, error) {
		return nil, &web.InputError{Fields: validation.Errors{{Field: "name", Messages: []string{"That name is not allowed."}}}}
	}}
	client := newApp(t, registering(refusing))
	fake := mailtest.New(client)

	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertUnprocessable().
		AssertJSONPath("errors.name", []any{"That name is not allowed."})

	client.AssertNothingReported()
	fake.AssertNothingSent()
}

func TestAnActionWhoseCreatePanicsIsReportedAndAnsweredTheSame(t *testing.T) {
	parallel(t)

	panicking := registrar{create: func(ctx context.Context, input map[string]any) (*user, error) {
		if _, err := insertUser(ctx, input); err != nil {
			return nil, err
		}
		panic("the users table is on fire")
	}}
	client := newApp(t, registering(panicking))
	fake := mailtest.New(client)

	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertOK().
		AssertJSONPath("status", "registration-received")

	client.AssertReported(keyring.ErrCreatePanickedForTest)
	fake.AssertNothingSent()
	if userCount(t, client, "ada@example.test") != 0 {
		t.Error("the panicking action's insert wasn't rolled back")
	}
}

func TestAnOpenActionWhoseCreatePanicsIsReportedWithItsStack(t *testing.T) {
	parallel(t)

	panicking := registrar{create: func(context.Context, map[string]any) (*user, error) {
		panic("the users table is on fire")
	}}
	client := newApp(t, registering(panicking, revealing))

	browser(client, "Browser 1").PostJSON("/register", registration("ada@example.test")).AssertInternalServerError().
		AssertReportedWhere(func(err error) bool {
			return errors.Is(err, keyring.ErrCreatePanickedForTest) && strings.Contains(err.Error(), "runtime/debug.Stack")
		})
}

// failingUsers find nobody by their login: FindForLogin fails, or panics.
type failingUsers struct {
	auth.ModelUsers[user]
	panics bool
}

var errUsersFailed = errors.New("the users are unreachable")

func (u failingUsers) FindForLogin(context.Context, string) (*user, error) {
	if u.panics {
		panic("the users are on fire")
	}

	return nil, errUsersFailed
}

func TestATakenAddressWhoseHolderCantBeFoundIsReportedAndAnsweredTheSame(t *testing.T) {
	parallel(t)

	taken := takenRegistrar{taken: func(context.Context, string) (bool, error) { return true, nil }}

	for _, users := range []failingUsers{{}, {panics: true}} {
		client := newApp(t, registering(registrar{}).CreateUsersWith(taken).FindUsersWith(users))
		fake := mailtest.New(client)

		browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK().
			AssertJSONPath("status", "registration-received")

		if users.panics {
			client.AssertReported(keyring.ErrHolderPanickedForTest)
		} else {
			client.AssertReported(errUsersFailed)
		}
		fake.AssertNothingSent()
	}
}

func TestALabelOfSeveralWordsIsLaravelsInTheTakenMessage(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing, func(cfg *keyring.Config) { cfg.Email = "email_address" }).
		CreateUsersWith(takenRegistrar{
			registrar: registrar{create: func(context.Context, map[string]any) (*user, error) { return nil, errors.New("not reached") }},
			taken:     func(context.Context, string) (bool, error) { return true, nil },
		}))

	form := registration("ada@example.test")
	form["email_address"] = "ada@example.test"
	browser(client, "Browser 1").PostJSON("/register", form).AssertUnprocessable().
		AssertJSONPath("errors.email_address", []any{"The email address has already been taken."})
}

func TestARegisteredListenerDoesntHoldUpTheNextRequestOnTheConnection(t *testing.T) {
	listening, release := make(chan struct{}, 1), make(chan struct{})
	k := registering(registrar{}).CreateUsersWith(takenRegistrar{
		registrar: registrar{lax: true, create: func(_ context.Context, input map[string]any) (*user, error) {
			hashed := "$2y$04$" + strings.Repeat("a", 53)

			return &user{ID: 1, Name: "Ada", Email: input["email"].(string), Password: &hashed}, nil
		}},
		taken: func(context.Context, string) (bool, error) { return false, nil },
	})
	app, err := laravel.New(laravel.Options{
		Env: config.NewEnv(map[string]string{
			"APP_ENV": "testing", "APP_KEY": crypt.GenerateKey(crypt.AES256CBC), "DATABASE_URL": "sqlite::memory:",
			"BCRYPT_ROUNDS": "4", "CACHE_STORE": "memory", "SESSION_DRIVER": "memory", "MAIL_MAILER": "log",
			"QUEUE_CONNECTION": "sync", "BROADCAST_CONNECTION": "discard", "OTEL_SDK_DISABLED": "true",
		}),
		Logger:   slog.New(slog.DiscardHandler),
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{k},
		Listeners: []laravel.Listener{laravel.ListenAtDispatch(func(context.Context, keyring.Registered[user]) error {
			listening <- struct{}{}
			<-release

			return nil
		})},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	// Keyring's tables, where registration looks for reserved addresses.
	for _, migration := range migrations.All {
		if err := migration.Run(app.Context(context.Background())); err != nil {
			t.Fatal(err)
		}
	}
	server := httptest.NewServer(app)
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	// One connection, kept alive between the two requests.
	client := &http.Client{Transport: &http.Transport{MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1}, Timeout: 10 * time.Second}
	send := func(method, path, body string) (int, bool, error) {
		req, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			return 0, false, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		reused := false
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		}))
		res, err := client.Do(req)
		if err != nil {
			return 0, reused, err
		}
		defer res.Body.Close()
		_, err = io.Copy(io.Discard, res.Body)

		return res.StatusCode, reused, err
	}

	status, _, err := send(http.MethodPost, "/register", `{"name":"Ada","email":"ada@example.test","password":"`+newcomer+`"}`)
	if err != nil || status != http.StatusOK {
		t.Fatalf("registering answered %d, %v", status, err)
	}
	select {
	case <-listening:
	case <-time.After(5 * time.Second):
		t.Fatal("the Registered listener never ran")
	}

	type answer struct {
		status int
		reused bool
		err    error
	}
	next := make(chan answer, 1)
	go func() {
		status, reused, err := send(http.MethodGet, "/register", "")
		next <- answer{status, reused, err}
	}()

	select {
	case got := <-next:
		if got.err != nil || got.status != http.StatusOK || !got.reused {
			t.Errorf("the next request answered %d, %v, on the same connection: %t", got.status, got.err, got.reused)
		}
	case <-time.After(2 * time.Second):
		t.Error("the next request on the connection waited for the Registered listener")
	}
}

func TestRevealingTakenAddressesSaysSoBesideTheFormsOtherErrors(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	form := registration("taylor@example.test")

	browser(client, "Browser 1").PostJSON("/register", form).AssertUnprocessable().
		AssertExactJSON(map[string]any{
			"message": "The email has already been taken.",
			"errors":  map[string]any{"email": []any{"The email has already been taken."}},
		})

	form["password_confirmation"] = "something else"
	browser(client, "Browser 1").PostJSON("/register", form).AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"The email has already been taken."}).
		AssertJSONPath("errors.password", []any{"The password field confirmation does not match."})

	fake.AssertNothingSent()
}

func TestRevealingTakenAddressesSignsANewUserInStraightAway(t *testing.T) {
	parallel(t)

	client := newApp(t, registering(registrar{}, revealing))
	client.FreezeSecond()
	fake := mailtest.New(client)
	b := browser(client, "Browser 1")

	b.PostJSON("/register", registration("ada@example.test")).AssertOK().AssertExactJSON(map[string]any{
		"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{},
	})

	if !signedIn(t, b) {
		t.Error("the new user isn't signed in")
	}
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 1 {
		t.Errorf("the records are %+v, want one at AAL1", rows)
	}
	if sent := sentTo(fake, "ada@example.test"); len(sent) != 1 || verificationLinkIn(sent[0], appURL(client)) == "" {
		t.Errorf("the new user was sent %v, want their verification link", sent)
	}
}

func TestRegistrationIsOnlyThereOnceItsTurnedOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	browser(client, "Browser 1").GetJSON("/register").AssertNotFound()
	browser(client, "Browser 1").GetJSON("/login").AssertJSONPath("props.canRegister", false)

	on := newApp(t, registering(registrar{}))
	browser(on, "Browser 1").GetJSON("/register").AssertOK().AssertExactJSON(map[string]any{"page": "register", "props": map[string]any{}})
	browser(on, "Browser 1").GetJSON("/login").AssertJSONPath("props.canRegister", true)
}

func TestSettingsRegistrationCantWorkWithStopTheApplicationStarting(t *testing.T) {
	parallel(t)

	type unverifiable struct {
		authenticatable
		ID            int64
		Email         string
		Password      *string
		RememberToken *string
	}

	for name, test := range map[string]struct {
		err  error
		want string
	}{
		"no action": {registerError(t, keyring.New[user](func(cfg *keyring.Config) {
			cfg.Features.Registration, cfg.Features.EmailVerification = true, true
		})), "give Keyring the application's CreatesNewUsers"},
		"hidden without verification": {registerError(t, keyring.New[user](func(cfg *keyring.Config) {
			cfg.Features.Registration = true
		}).CreateUsersWith(registrar{})), "needs Features.EmailVerification"},
		"no note to a taken address": {registerError(t, registering(registrar{}, func(cfg *keyring.Config) {
			cfg.Notifications.Off = []string{"already_registered"}
		})), `Notifications.Off has "already_registered"`},
		"no address field": {registerError(t, registering(registrar{}, func(cfg *keyring.Config) {
			cfg.Email = ""
		})), "Email is"},
	} {
		if test.err == nil || !strings.Contains(test.err.Error(), test.want) {
			t.Errorf("%s: Register answered %v", name, test.err)
		}
	}

	_, err := laravel.New(laravel.Options{Packages: []laravel.Package{keyring.New[unverifiable](func(cfg *keyring.Config) { cfg.Features.EmailVerification = true })}})
	if err == nil || !strings.Contains(err.Error(), "has no EmailVerifiedAt field") || !strings.Contains(err.Error(), "isn't an auth.MustVerifyEmail") {
		t.Errorf("a user type with no verification: Register answered %v", err)
	}

	// Revealing taken addresses needs no verification.
	if err := registerError(t, keyring.New[user](func(cfg *keyring.Config) {
		cfg.Features.Registration, cfg.Registration.RevealTaken = true, true
	}).CreateUsersWith(registrar{})); err != nil && strings.Contains(err.Error(), "keyring:") {
		t.Errorf("Register refused registration that reveals taken addresses: %v", err)
	}
}
