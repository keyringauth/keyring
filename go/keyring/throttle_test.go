package keyring_test

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/web"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// tight is three attempts a minute from one address, and a cap of four
// failures in a row, with a minute's attempts for an account out of the
// way.
func tight(cfg *keyring.Config) {
	cfg.Limits.PerIP = 3
	cfg.Limits.PerAccount = 100
	cfg.Limits.Consecutive = 4
}

// knownBrowsers is four failures in a row on the password, of which
// browsers the account hasn't signed in from may make two, with the
// per-minute limits out of the way and devices on.
func knownBrowsers(cfg *keyring.Config) {
	cfg.Limits.PerIP = 0
	cfg.Limits.PerAccount = 100
	cfg.Limits.Consecutive = 4
	cfg.Limits.ConsecutiveElsewhere = 2
	cfg.Features.Devices = true
}

// failureCounts are the password's failures in a row, from browsers the
// account hasn't signed in from and from those it has, or -1 for no row.
func failureCounts(t testing.TB, client *laraveltest.Client) (int64, int64) {
	t.Helper()

	type counts struct {
		Failures      int64 `db:"failures"`
		KnownFailures int64 `db:"known_failures"`
	}
	row, err := db.SelectOne[counts](client.Context(), "select failures, known_failures from keyring_failure_counts")
	if _, missing := errors.AsType[*db.NotFoundError](err); missing {
		return -1, -1
	}
	if err != nil {
		t.Fatal(err)
	}

	return row.Failures, row.KnownFailures
}

func TestTheSixthAttemptInAMinuteIsRefusedEvenWithTheRightPassword(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 5 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}

	signIn(b, "taylor@example.test", password).
		AssertStatus(429).
		AssertExactJSON(map[string]any{
			"reason":  "throttled",
			"message": "Too many login attempts. Please try again in 60 seconds.",
			"errors":  map[string]any{"email": []any{"Too many login attempts. Please try again in 60 seconds."}},
		})
	if signedIn(t, b) {
		t.Error("the browser signed in past the limit")
	}
}

func TestABrowserPostingTheFormIsSentBackToItWhenLockedOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	for range 5 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}

	// A page visit gets the 422 that goes back to the form, with the
	// lockout's message on the field, where a 429 would be an error page.
	form := client.NewBrowser().WithHeader("User-Agent", "Browser 1").From("/login").WithoutRedirects()
	form.Post("/login", url.Values{"email": {"taylor@example.test"}, "password": {password}}).
		AssertRedirectBackWithErrors("email").
		AssertSessionWhere("errors.default", func(errors []flashedError) bool {
			return len(errors) == 1 && errors[0].Field == "email" &&
				len(errors[0].Messages) == 1 && errors[0].Messages[0] == "Too many login attempts. Please try again in 60 seconds."
		})
}

// flashedError is a field's errors as the session keeps them for the form.
type flashedError struct {
	Field    string
	Messages []string
}

func TestEachLockoutLastsTwiceAsLongAsTheLast(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for _, lock := range []string{"60", "120", "240"} {
		for range 5 {
			signIn(b, "taylor@example.test", wrong).AssertStatus(422)
		}

		signIn(b, "taylor@example.test", wrong).
			AssertStatus(429).
			AssertJSONPath("errors.email.0", "Too many login attempts. Please try again in "+lock+" seconds.")

		wait, _ := time.ParseDuration(lock + "s")
		client.Travel(wait + time.Second)
	}
}

func TestANameNobodyHasIsRefusedAfterAsManyFailuresAsOneWithAnAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	b := browser(client, "Browser 1")

	for range 5 {
		signIn(b, "nobody@example.test", wrong).AssertStatus(422)
	}
	signIn(b, "nobody@example.test", wrong).AssertStatus(429)
}

func TestTheLimitOnAnAccountCountsEveryNameThatFindsIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	// Each spelling has a minute of its own, as typed, but they're all the
	// account's, whose own limit refuses the sixth without saying so.
	spellings := []string{"taylor@example.test", "Taylor@example.test", "TAYLOR@example.test", " taylor@example.test", "taylor@Example.test"}
	for _, spelling := range spellings {
		signIn(browser(client, "Browser 1"), spelling, wrong).AssertStatus(422)
	}

	signIn(browser(client, "Browser 2"), "taylor@EXAMPLE.test", password).AssertStatus(429)
}

func TestAnAttemptTheAddressRefusesIsntCountedAgainstTheAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(tight))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 3 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}
	signIn(b, "taylor@example.test", wrong).AssertStatus(429)

	if failures, _ := failureCounts(t, client); failures != 3 {
		t.Errorf("the account has %d failures in a row, want 3", failures)
	}
}

func TestFailuresInARowUpToTheCapRefuseThePasswordUntilCleared(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(tight))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	// However slowly they come: a new minute for every attempt.
	for range 4 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
		client.Travel(61 * time.Second)
	}
	if failures, _ := failureCounts(t, client); failures != 4 {
		t.Errorf("the account has %d failures in a row, want 4", failures)
	}

	signIn(b, "taylor@example.test", password).
		AssertStatus(429).
		AssertJSONPath("errors.email.0", "Too many failed attempts. Reset your password to sign in again.")
	if signedIn(t, b) {
		t.Error("the browser signed in past the cap")
	}

	clearAccount(t, client, "taylor@example.test")
	if failures, _ := failureCounts(t, client); failures != -1 {
		t.Errorf("clearing the account left %d failures in a row", failures)
	}
	signIn(b, "taylor@example.test", password).AssertOK()
}

func clearAccount(t testing.TB, client *laraveltest.Client, email string) {
	t.Helper()

	found, err := auth.ModelUsers[user]{}.FindForLogin(client.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyring.From[user](client.Context()).ClearAccount(client.Context(), found); err != nil {
		t.Fatal(err)
	}
}

func TestSigningInClearsTheAccountsFailuresAndGivesBackTheAddressAttempt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(tight))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	if failures, _ := failureCounts(t, client); failures != 1 {
		t.Errorf("the account has %d failures in a row, want 1", failures)
	}

	signIn(b, "taylor@example.test", password).AssertOK()
	if failures, _ := failureCounts(t, client); failures != -1 {
		t.Errorf("signing in left %d failures in a row", failures)
	}

	// The address has had two attempts and gave one back, so two more fit
	// in its three a minute before it refuses.
	other := browser(client, "Browser 2")
	for range 2 {
		signIn(other, "other@example.test", wrong).AssertStatus(422)
	}
	signIn(other, "other@example.test", wrong).AssertStatus(429)
}

func TestASignInThatOpenedTheNamesMinuteLeavesNothingCountedUnderIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	// Another browser, which the account doesn't know, counts under the
	// same name as typed. The sign in gave its attempt back, so five wrong
	// passwords fit in the minute before the sixth is refused.
	other := browser(client, "Browser 2")
	for range 5 {
		signIn(other, "taylor@example.test", wrong).AssertStatus(422)
	}
	signIn(other, "taylor@example.test", wrong).AssertStatus(429)
}

func TestClearingTheAccountStartsItsMinuteOver(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 5 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}
	signIn(b, "taylor@example.test", password).AssertStatus(429)

	clearAccount(t, client, "taylor@example.test")

	// The name typed keeps its count, and the right password still gets
	// past it.
	signIn(b, "taylor@example.test", password).AssertOK()
}

// knownBrowser is a browser that has signed in to the account, and signed
// out again: it keeps its device cookie.
func knownBrowser(t testing.TB, client *laraveltest.Client) *laraveltest.Client {
	t.Helper()

	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	return b
}

func TestAStrangerGuessingCantLockTheOwnersBrowserOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(knownBrowsers))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	owner := knownBrowser(t, client)
	stranger := browser(client, "Browser 2")

	for range 2 {
		signIn(stranger, "taylor@example.test", wrong).AssertStatus(422)
	}

	// The stranger has made the failures strangers may make, the right
	// password included.
	signIn(stranger, "taylor@example.test", password).AssertStatus(429)
	if failures, known := failureCounts(t, client); failures != 2 || known != 0 {
		t.Errorf("the counts are %d and %d, want 2 and 0", failures, known)
	}

	// The owner's browser has the rest.
	signIn(owner, "taylor@example.test", password).AssertOK()

	// Signing in clears only what its own kind of browser failed, or it
	// would hand the stranger their guesses back.
	if failures, known := failureCounts(t, client); failures != 2 || known != 0 {
		t.Errorf("the counts are %d and %d, want 2 and 0", failures, known)
	}
	signIn(stranger, "taylor@example.test", password).AssertStatus(429)
}

func TestANameEndingInKnownDoesntShareTheKnownBrowsersFailures(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 0
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 5
		cfg.Limits.ConsecutiveElsewhere = 0
		cfg.Features.Devices = true
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	owner := knownBrowser(t, client)
	stranger := browser(client, "Browser 2")

	// A name nobody has, typed to look like the known browser's bucket.
	for range 5 {
		signIn(stranger, "taylor@example.test|known", wrong).AssertStatus(422)
	}

	// The owner's first typo from their own browser counts under the
	// known browser's own bucket, which the stranger hasn't touched.
	signIn(owner, "taylor@example.test", wrong).AssertStatus(422)
}

func TestANameEndingInKnownDoesntShareTheKnownBrowsersMinute(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 0
		cfg.Features.Devices = true
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	owner := knownBrowser(t, client)
	stranger := browser(client, "Browser 2")

	// A minute's attempts under a name nobody has, typed to look like the
	// known browser's minute under the owner's.
	for range 5 {
		signIn(stranger, "taylor@example.test|known", wrong).AssertStatus(422)
	}
	signIn(stranger, "taylor@example.test|known", wrong).AssertStatus(429)

	// The owner's first typo from their own browser counts under the
	// known browser's own minute, which the stranger hasn't touched.
	signIn(owner, "taylor@example.test", wrong).AssertStatus(422)
}

func TestWithDevicesOffTheWholeCapIsShared(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(knownBrowsers, func(cfg *keyring.Config) {
		cfg.Features.Devices = false
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	// No browser is known, so none is kept part of the cap for: every
	// failure up to it is everyone's.
	for range 4 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}
	if failures, _ := failureCounts(t, client); failures != 4 {
		t.Errorf("the account has %d failures in a row, want 4", failures)
	}
	signIn(b, "taylor@example.test", password).AssertStatus(429)
}

func TestAKnownBrowsersFailuresCountApartAndItsSuccessClearsThem(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(knownBrowsers))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	owner := knownBrowser(t, client)

	for range 3 {
		signIn(owner, "taylor@example.test", wrong).AssertStatus(422)
	}
	if failures, known := failureCounts(t, client); failures != 0 || known != 3 {
		t.Errorf("the counts are %d and %d, want 0 and 3", failures, known)
	}

	signIn(owner, "taylor@example.test", password).AssertOK()
	if failures, _ := failureCounts(t, client); failures != -1 {
		t.Error("the owner's sign in left their failures counted")
	}
}

func TestASignInClearsOnlyItsOwnKindOfBrowsersFailuresWhenBothHaveSome(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(knownBrowsers))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	owner := knownBrowser(t, client)
	stranger := browser(client, "Browser 2")

	signIn(stranger, "taylor@example.test", wrong).AssertStatus(422)
	signIn(owner, "taylor@example.test", wrong).AssertStatus(422)
	if failures, known := failureCounts(t, client); failures != 1 || known != 1 {
		t.Fatalf("the counts are %d and %d, want 1 and 1", failures, known)
	}

	// The owner's browser clears its own, and leaves the stranger's.
	signIn(owner, "taylor@example.test", password).AssertOK()
	if failures, known := failureCounts(t, client); failures != 1 || known != 0 {
		t.Errorf("after the owner's sign in the counts are %d and %d, want 1 and 0", failures, known)
	}
	owner.PostJSON("/logout", map[string]any{}).AssertNoContent()

	// And a browser the account doesn't know clears only strangers'.
	signIn(owner, "taylor@example.test", wrong).AssertStatus(422)
	signIn(stranger, "taylor@example.test", password).AssertOK()
	if failures, known := failureCounts(t, client); failures != 0 || known != 1 {
		t.Errorf("after the stranger's sign in the counts are %d and %d, want 0 and 1", failures, known)
	}
}

func TestTheLockStrangersReachLastsUntilTheAccountIsCleared(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(knownBrowsers))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	stranger := browser(client, "Browser 1")

	for range 2 {
		signIn(stranger, "taylor@example.test", wrong).AssertStatus(422)
	}

	// However long anyone waits past the longest lock, a browser the
	// account hasn't signed in from can't sign in, the right password
	// included.
	client.Travel(48 * time.Hour)
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).
		AssertStatus(429).
		AssertJSONPath("errors.email.0", "Too many failed attempts. Reset your password to sign in again.")

	clearAccount(t, client, "taylor@example.test")
	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertOK()
}

func TestARefusalIsAnnouncedAsALockoutAndAWrongPasswordAsAFailure(t *testing.T) {
	parallel(t)

	var failed, lockouts, locked int
	listeners := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners,
			laravel.Listen(func(_ context.Context, e keyring.FactorFailed[user]) error {
				failed++

				return nil
			}),
			laravel.Listen(func(_ context.Context, e keyring.Lockout) error {
				lockouts++

				return nil
			}),
			laravel.Listen(func(_ context.Context, e keyring.AccountLocked[user]) error {
				locked++

				return nil
			}),
		)
	})
	client := newApp(t, quick(tight), listeners)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for range 3 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	}
	signIn(b, "taylor@example.test", wrong).AssertStatus(429)

	if failed != 3 || lockouts != 1 || locked != 0 {
		t.Errorf("FactorFailed %d, Lockout %d, AccountLocked %d times, want 3, 1 and 0", failed, lockouts, locked)
	}

	// The fourth failure in a row, a minute on, reaches the cap.
	client.Travel(61 * time.Second)
	signIn(b, "taylor@example.test", wrong).AssertStatus(422)
	if locked != 1 {
		t.Errorf("AccountLocked was dispatched %d times, want once", locked)
	}
}

func TestLockAfterHoldsAnAccountWithNoCapOnFailuresInARow(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 0
		cfg.Limits.PerAccount = 3
		cfg.Limits.Consecutive = 0
		cfg.Limits.LockAfter = 2
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	// Two lockouts in a day.
	for range 2 {
		b := browser(client, "Browser 1")
		for range 3 {
			signIn(b, "taylor@example.test", wrong).AssertStatus(422)
		}
		signIn(b, "taylor@example.test", wrong).AssertStatus(429)
		client.Travel(5 * time.Minute)
	}

	// However long anyone waits, the account is held until it's cleared.
	client.Travel(2 * time.Hour)
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).
		AssertStatus(429).
		AssertJSONPath("errors.email.0", "Too many failed attempts. Reset your password to sign in again.")

	clearAccount(t, client, "taylor@example.test")
	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertOK()
}

func TestAnAddressesLocksGrowToLongestIPLock(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 1
		cfg.Limits.PerAccount = 100
		cfg.Limits.LongestIPLock = time.Minute
	}))
	client.FreezeSecond()
	b := browser(client, "Browser 1")

	// The first lock is a minute, and the second would be two without
	// LongestIPLock, as an account's grows to LongestLock.
	for i := range 2 {
		signIn(b, "nobody"+strconv.Itoa(i)+"@example.test", wrong).AssertStatus(422)
		signIn(b, "someone@example.test", wrong).AssertStatus(429).
			AssertJSONPath("errors.email.0", "Too many login attempts. Please try again in 60 seconds.")
		client.Travel(61 * time.Second)
	}
}

func TestAFailureInARowCountedGoingInIsGivenBackWhenTheCheckFails(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(tight))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", wrong).AssertStatus(422)

	// Checking the password fails part way: its authenticators are under
	// another type, which is neither right nor wrong.
	addTotp(t, client, id, 30)
	if _, err := db.Table("keyring_authenticators").Update(client.Context(), db.Values{"authenticatable_type": "user"}); err != nil {
		t.Fatal(err)
	}
	signIn(b, "taylor@example.test", password).AssertStatus(500)

	if failures, _ := failureCounts(t, client); failures != 1 {
		t.Errorf("the account has %d failures in a row, want the 1 from before", failures)
	}
}

func TestASignInUnderATypedNameGivesBackOnlyItsOwnAttempt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 0
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")

	owner := browser(client, "Browser 1")
	signIn(owner, "taylor@example.test", wrong).AssertStatus(422)
	signIn(owner, "taylor@example.test", wrong).AssertStatus(422)
	signIn(owner, "taylor@example.test", password).AssertOK()

	// The name as typed keeps the two failures, which clearing it would
	// hand back to whoever is guessing, and gives back the sign in's own
	// attempt: three more in the minute, not five, and not two.
	stranger := browser(client, "Browser 2")
	for range 3 {
		signIn(stranger, "taylor@example.test", wrong).AssertStatus(422)
	}
	signIn(stranger, "taylor@example.test", wrong).AssertStatus(429)
}

func TestAHeldNameNobodyHasIsRefusedWithoutLookingAtThePassword(t *testing.T) {
	parallel(t)

	var failed, lockouts int
	listeners := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners,
			laravel.Listen(func(_ context.Context, e keyring.FactorFailed[user]) error {
				failed++

				return nil
			}),
			laravel.Listen(func(_ context.Context, e keyring.Lockout) error {
				lockouts++

				return nil
			}),
		)
	})
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerIP = 0
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 3
	}), listeners)
	client.FreezeSecond()
	b := browser(client, "Browser 1")

	for range 3 {
		signIn(b, "nobody@example.test", wrong).AssertStatus(422)
	}
	// The name as typed has used its failures in a row up. Nobody is
	// behind it, so there's no account whose own limits would let the
	// password be looked at: it's refused as a lockout, not failed as a
	// wrong password.
	signIn(b, "nobody@example.test", wrong).AssertStatus(429)

	if failed != 3 || lockouts != 1 {
		t.Errorf("FactorFailed %d and Lockout %d times, want 3 and 1", failed, lockouts)
	}
}

// fromFlyClientIP reads the visitor's address from the header Fly sets,
// as an application whose proxies Laravel for Go can't trust that way does.
func fromFlyClientIP(cfg *keyring.Config) {
	cfg.ClientIP = func(r *web.Request) string { return r.Header.Get("Fly-Client-IP") }
}

func TestTheLimitForAnAddressGoesByTheClientIPTheApplicationWorksOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(tight, fromFlyClientIP))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	from := func(ip string) *laraveltest.Client {
		return browser(client, "Browser 1").WithHeader("Fly-Client-IP", ip)
	}

	for range 3 {
		signIn(from("198.51.100.7"), "taylor@example.test", wrong).AssertStatus(422)
	}

	signIn(from("198.51.100.7"), "taylor@example.test", wrong).AssertStatus(429)
	signIn(from("203.0.113.9"), "taylor@example.test", wrong).AssertStatus(422)
}

func TestAClientIPThatIsntAnAddressFallsBackToTheRequests(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(tight, fromFlyClientIP, func(cfg *keyring.Config) {
		// Out of the way, so every 429 is the address's limit.
		cfg.Limits.Consecutive = 100
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	from := func(header string) *laraveltest.Client {
		return browser(client, "Browser 1").WithHeader("Fly-Client-IP", header)
	}

	// Junk that differs each time is still one address, the request's,
	// which the fourth is over the limit of. An address with a zone is
	// junk too: the zone is whatever the client wrote.
	junk := []string{
		"not an address", "1.2.3.4, 5.6.7.8", "999.1.1.1",
		"<script>", "::1%<script>", "fe80::1%" + strings.Repeat("a", 5000),
	}
	for i, header := range junk {
		want := 422
		if i >= 3 {
			want = 429
		}
		signIn(from(header), "taylor@example.test", wrong).AssertStatus(want)
	}

	for _, row := range events(t, client) {
		if ip, err := netip.ParseAddr(text(row.IP)); err != nil || ip.Zone() != "" {
			t.Errorf("the %s entry kept %.60q, want the request's address", row.Type, text(row.IP))
		}
	}
}

func TestARendererOfTheApplicationsOwnCanReadWhyKeyringRefused(t *testing.T) {
	parallel(t)

	readingWhy := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Errors.Render = func(r *web.Request, err error) *web.Response {
			if _, ok := errors.AsType[*web.InputError](err); !ok {
				return nil
			}

			return web.JSON(map[string]any{"why": keyring.RefusalReasonOf(err)}).WithStatus(http.StatusUnprocessableEntity)
		}
	})
	// A form that doesn't ask for JSON gets a lockout back as errors on
	// the form, and the renderer still reads why.
	form := func(b *laraveltest.Client) *laraveltest.Client {
		return b.WithHeader("Accept", "text/html")
	}
	formSignIn := func(b *laraveltest.Client, email, pass string) *webtest.Response {
		return form(b).Post("/login", url.Values{"email": {email}, "password": {pass}})
	}

	// Each its own app, as two apps at once wait on each other's
	// transactions on PostgreSQL.
	t.Run("a refusal and a throttle", func(t *testing.T) {
		client := newApp(t, quick(), readingWhy)
		client.FreezeSecond()
		createUser(t, client, "taylor@example.test")

		signIn(browser(client, "Browser 1"), "taylor@example.test", wrong).AssertStatus(422).AssertExactJSON(map[string]any{"why": "invalid_credentials"})
		browser(client, "Browser 1").PostJSON("/login", map[string]any{}).AssertStatus(422).AssertExactJSON(map[string]any{"why": ""})

		for range 4 {
			formSignIn(browser(client, "Browser 2"), "taylor@example.test", wrong).AssertExactJSON(map[string]any{"why": "invalid_credentials"})
		}
		formSignIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertExactJSON(map[string]any{"why": "throttled"})
	})

	t.Run("lockouts", func(t *testing.T) {
		client := newApp(t, quick(func(cfg *keyring.Config) {
			cfg.Limits.PerIP = 0
			cfg.Limits.PerAccount = 100
			cfg.Limits.Consecutive = 3
		}), readingWhy)
		client.FreezeSecond()
		createUser(t, client, "taylor@example.test")
		for range 3 {
			formSignIn(browser(client, "Browser 1"), "taylor@example.test", wrong).AssertExactJSON(map[string]any{"why": "invalid_credentials"})
		}
		formSignIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertExactJSON(map[string]any{"why": "account_locked"})

		userWithApp(t, client, "abigail@example.test")
		b := browser(client, "Browser 2")
		passwordStep(t, b, "abigail@example.test")
		for range 3 {
			form(b).Post("/login/challenge/totp", url.Values{"code": {"000000"}}).AssertExactJSON(map[string]any{"why": "invalid_proof"})
		}
		form(b).Post("/login/challenge/totp", url.Values{"code": {code(client, 0)}}).AssertExactJSON(map[string]any{"why": "factor_locked"})
	})
}

func TestClearAccountClearsEmailCodeFailuresWhenCodesSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	now := time.Now().UTC().Format("2006-01-02 15:04:05")

	if err := db.Table("keyring_failure_counts").Insert(client.Context(), db.Values{
		"id":                   "ec",
		"authenticatable_type": `App\Models\User`,
		"authenticatable_id":   id,
		"factor":               "email-code",
		"authenticator":        "email-code",
		"failures":             10,
		"known_failures":       0,
		"locked_at":            now,
		"created_at":           now,
		"updated_at":           now,
	}); err != nil {
		t.Fatal(err)
	}

	clearAccount(t, client, "taylor@example.test")

	if failures, _ := failureCounts(t, client); failures != -1 {
		t.Errorf("ClearAccount left %d email-code failures in a row", failures)
	}
}
