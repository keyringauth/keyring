package keyring_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/str"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/totp"
)

// The challenge at sign in: a password, then an authenticator app's code
// or a recovery code, as the PHP package's challenge pages take them.

// appSecret is the secret the tests' authenticator apps make their codes
// from unless they say otherwise: RFC 6238's SHA-1 test key, in base32.
const appSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

var appKey = []byte("12345678901234567890")

// otherSecret is a secret of its own, for an app whose codes aren't the
// test's.
const otherSecret = "JBSWY3DPEHPK3PXP"

// addApp gives the user a confirmed authenticator app with the secret,
// encrypted with the application key, making codes with the digest, as
// the PHP package keeps one. It returns its ID.
func addApp(t testing.TB, client *laraveltest.Client, id int64, secret, algorithm string) string {
	t.Helper()

	encrypted, err := crypt.EncryptString(client.Context(), secret)
	if err != nil {
		t.Fatal(err)
	}

	return addAuthenticator(t, client, id, db.Values{
		"factor": "totp", "name": "Authenticator app", "secret": encrypted, "meta": `{"algorithm":"` + algorithm + `"}`,
	})
}

// addAuthenticator gives the user a confirmed authenticator, added now,
// and returns its ID.
func addAuthenticator(t testing.TB, client *laraveltest.Client, id int64, values db.Values) string {
	t.Helper()

	at := date.Now(client.Context()).UTC().Truncate(time.Second)
	authenticator := strings.ToLower(str.ULID())
	row := db.Values{
		"id": authenticator, "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"confirmed_at": at, "created_at": at, "updated_at": at,
	}
	for column, value := range values {
		row[column] = value
	}
	if err := db.Table("keyring_authenticators").Insert(client.Context(), row); err != nil {
		t.Fatal(err)
	}

	return authenticator
}

// userWithApp is a user with the test password and an authenticator app
// making codes from appSecret. It returns their ID and the app's.
func userWithApp(t testing.TB, client *laraveltest.Client, email string) (int64, string) {
	t.Helper()

	id := createUser(t, client, email)

	return id, addApp(t, client, id, appSecret, "sha1")
}

// addRecoveryCodes gives the user a new set of recovery codes, made by
// Keyring and kept as the PHP package keeps a set. It returns the codes
// and the set's ID.
func addRecoveryCodes(t testing.TB, client *laraveltest.Client, id int64) ([]string, string) {
	t.Helper()

	set, err := keyring.From[user](client.Context()).GenerateRecoveryCodes(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return set.Codes, addRecoverySet(t, client, id, set.Secret)
}

// addRecoverySet gives the user a set of recovery codes with the secret
// given, a JSON list of keyed hashes, encrypted as the PHP package keeps
// it, and returns its ID.
func addRecoverySet(t testing.TB, client *laraveltest.Client, id int64, secret string) string {
	t.Helper()

	encrypted, err := crypt.EncryptString(client.Context(), secret)
	if err != nil {
		t.Fatal(err)
	}

	return addAuthenticator(t, client, id, db.Values{"factor": "recovery", "name": "Recovery codes", "secret": encrypted})
}

// code is the test apps' code from offset steps from now.
func code(client *laraveltest.Client, offset int64) string {
	return totp.Code(appKey, totp.SHA1, totp.Timestep(client.Now())+offset)
}

// passwordStep signs in with the password, which asks for more.
func passwordStep(t testing.TB, b *laraveltest.Client, email string) {
	t.Helper()

	signIn(b, email, password).AssertStatus(202).
		AssertJSONPath("status", "challenge").
		AssertJSONPath("page", "challenge")
}

// answer answers the challenge for factor with a code.
func answer(b *laraveltest.Client, factor, code string) *webtest.Response {
	return b.PostJSON("/login/challenge/"+factor, map[string]any{"code": code})
}

// authenticatorRow is a keyring_authenticators row as a test reads it.
type authenticatorRow struct {
	Secret     *string `db:"secret"`
	Meta       *string `db:"meta"`
	LastUsedAt *string `db:"last_used_at"`
	UpdatedAt  *string `db:"updated_at"`
}

// authenticatorOf reads one of keyring_authenticators' rows, its times as
// stored text where the database keeps them as text.
func authenticatorOf(t testing.TB, client *laraveltest.Client, id string) authenticatorRow {
	t.Helper()

	cast := "cast(%s as " + textCast(client.Context()) + ")"
	query := "select secret, meta, " + strings.ReplaceAll(cast, "%s", "last_used_at") + " as last_used_at, " +
		strings.ReplaceAll(cast, "%s", "updated_at") + " as updated_at from keyring_authenticators where id = ?"
	row, err := db.SelectOne[authenticatorRow](client.Context(), query, id)
	if err != nil {
		t.Fatal(err)
	}
	row.Meta = compactJSON(client.Context(), row.Meta)

	return row
}

func TestARightCodeSignsInAtAAL2(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	_, app := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.GetJSON("/login/challenge").AssertOK().
		AssertJSONPath("page", "challenge").
		AssertJSONPath("props.purpose", "login").
		AssertJSONPath("props.factor", "totp").
		AssertJSONPath("props.authenticator", map[string]any{"factor": "totp", "id": app, "name": "Authenticator app"}).
		AssertJSONPath("props.challenge", []any{}).
		AssertJSONPath("props.alternatives", []any{}).
		AssertJSONPath("props.canTrustDevice", false).
		AssertJSONPath("props.expiresAt", time.Unix(client.Now().Unix()+600, 0).UTC().Format("2006-01-02T15:04:05+00:00"))

	answer(b, "totp", code(client, 0)).AssertOK().
		AssertExactJSON(map[string]any{"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{}})

	if !signedIn(t, b) {
		t.Fatal("a right code didn't sign in")
	}
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 2 {
		t.Errorf("the sign in was recorded as %+v, want one session at AAL2", rows)
	}
	if signedInAs := loggedOf(t, client, "signed_in"); len(signedInAs) != 1 || *signedInAs[0].Meta != `{"factors":["password","totp"]}` {
		t.Errorf("signed_in was logged as %+v", signedInAs)
	}
}

func TestTheAppsStepIsSpentOnItsRowAsThePHPPackageWritesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	_, app := userWithApp(t, client, "taylor@example.test")
	before := authenticatorOf(t, client, app)
	client.Travel(5 * time.Second)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "totp", code(client, -1)).AssertOK()

	after := authenticatorOf(t, client, app)
	step := totp.Timestep(client.Now()) - 1
	if *after.Meta != `{"algorithm":"sha1","last_timestep":`+strconv.FormatInt(step, 10)+`}` {
		t.Errorf("the meta is %s, want the step the code was from after the digest", *after.Meta)
	}
	// The secret isn't written again for nothing.
	if *after.Secret != *before.Secret {
		t.Error("the secret was encrypted again")
	}
	now := client.Now().UTC().Format("2006-01-02 15:04:05")
	if after.LastUsedAt == nil || !strings.HasPrefix(*after.LastUsedAt, now) || after.UpdatedAt == nil || !strings.HasPrefix(*after.UpdatedAt, now) {
		t.Errorf("last used at %v and updated at %v, want %s", after.LastUsedAt, after.UpdatedAt, now)
	}
}

func TestACodeWorksOnceFromAnyBrowser(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	first, second := browser(client, "Browser 1"), browser(client, "Browser 2")
	passwordStep(t, first, "taylor@example.test")
	passwordStep(t, second, "taylor@example.test")

	answer(first, "totp", code(client, 0)).AssertOK()

	answer(second, "totp", code(client, 0)).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	if signedIn(t, second) {
		t.Error("a code used already signed in a second browser")
	}

	// The step before is older than the one used, so never works again;
	// the next one does.
	answer(second, "totp", code(client, -1)).AssertUnprocessable()
	answer(second, "totp", code(client, 1)).AssertOK()
}

func TestTwoBrowsersWithTheSameCodeAtOnceCantBothSignIn(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	first, second := browser(client, "Browser 1"), browser(client, "Browser 2")
	passwordStep(t, first, "taylor@example.test")
	passwordStep(t, second, "taylor@example.test")
	right := code(client, 0)

	// Both find the code right on the row as it was; the second spends it
	// while the first is on its way to the lock.
	var raced atomic.Bool
	var meanwhile *webtest.Response
	keyring.OnConsumingForTest(t.Cleanup, func(context.Context) {
		if raced.CompareAndSwap(false, true) {
			meanwhile = answer(second, "totp", right)
		}
	})

	answer(first, "totp", right).AssertUnprocessable()

	meanwhile.AssertOK()
	if signedIn(t, first) {
		t.Error("both browsers signed in with one code")
	}
}

func TestCodesFromOneStepEitherSideOfNowWorkAndNoneFromFurtherOff(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()

	for offset, works := range map[int64]bool{-2: false, -1: true, 0: true, 1: true, 2: false} {
		email := "user" + strconv.FormatInt(offset+2, 10) + "@example.test"
		userWithApp(t, client, email)
		b := browser(client, "Browser 1")
		passwordStep(t, b, email)

		if status := answer(b, "totp", code(client, offset)).Status; (status == 200) != works {
			t.Errorf("a code from %d steps off answered %d", offset, status)
		}
	}
}

func TestAWindowOfZeroTakesOnlyThisStepsCode(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Factors.TotpWindow = 0 }))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "totp", code(client, -1)).AssertUnprocessable()
	answer(b, "totp", code(client, 1)).AssertUnprocessable()
	answer(b, "totp", code(client, 0)).AssertOK()
}

func TestAWrongCodeThenTheRightOneSignsIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "totp", "000000").AssertUnprocessable().
		AssertExactJSON(map[string]any{
			"reason":  "invalid_proof",
			"message": "That didn't work. Check it and try again.",
			"errors":  map[string]any{"code": []any{"That didn't work. Check it and try again."}},
		})
	if signedIn(t, b) {
		t.Fatal("a wrong code signed in")
	}

	// Pasted with a space and a dash, as apps show it.
	right := code(client, 0)
	answer(b, "totp", right[:3]+" -"+right[3:]).AssertOK()
	if !signedIn(t, b) {
		t.Error("the right code didn't sign in")
	}
}

func TestAWrongCodeTakesTheTimeboxAndARightOneDoesnt(t *testing.T) {
	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) { cfg.Timebox = 300 * time.Millisecond }))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	started := time.Now()
	answer(b, "totp", "000000").AssertUnprocessable()
	if took := time.Since(started); took < 300*time.Millisecond {
		t.Errorf("a wrong code was answered after %s, want the timebox's 300ms", took)
	}

	started = time.Now()
	answer(b, "totp", code(client, 0)).AssertOK()
	if took := time.Since(started); took >= 300*time.Millisecond {
		t.Errorf("a right code was answered after %s, want at once", took)
	}
}

func TestAWrongCodeAfterThePasswordIsLoggedAsAFailedSecondFactor(t *testing.T) {
	parallel(t)

	var failures []keyring.FactorFailed[user]
	client := newApp(t, quick(), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.ListenAtDispatch(func(_ context.Context, e keyring.FactorFailed[user]) error {
			failures = append(failures, e)

			return nil
		}))
	}))
	client.FreezeSecond()
	_, app := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "totp", "000000").AssertUnprocessable()

	failed := loggedOf(t, client, "factor_failed")
	second := loggedOf(t, client, "second_factor_failed")
	if len(failed) != 1 || len(second) != 1 || *failed[0].Factor != "totp" || *second[0].Factor != "totp" || second[0].Severity != "warning" {
		t.Fatalf("logged %+v and %+v", failed, second)
	}
	if failed[0].RequestID == nil || second[0].RequestID == nil || *failed[0].RequestID != *second[0].RequestID {
		t.Error("the two entries have different request IDs")
	}
	if len(failures) < 1 || failures[0].Purpose != "login" || failures[0].FirstFactor != "password" || failures[0].AuthenticatorID != app ||
		!failures[0].AfterFirstFactor() || !failures[0].AfterPassword() {
		t.Errorf("FactorFailed was %+v", failures)
	}

	// A wrong password is a first step that failed: no second_factor_failed.
	signIn(browser(client, "Browser 2"), "taylor@example.test", wrong).AssertUnprocessable()
	if second := loggedOf(t, client, "second_factor_failed"); len(second) != 1 {
		t.Errorf("a wrong password was logged as %d failed second factors", len(second))
	}
}

func TestARecoveryCodeWorksOnceAndTheRestCountDown(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, app := userWithApp(t, client, "taylor@example.test")
	codes, set := addRecoveryCodes(t, client, id)
	first := browser(client, "Browser 1")
	passwordStep(t, first, "taylor@example.test")

	first.GetJSON("/login/challenge").AssertOK().
		AssertJSONPath("props.alternatives", []any{map[string]any{
			"factor": "recovery", "id": set, "name": "Recovery codes", "remaining": float64(8), "replace": false,
		}})

	// Typed in capitals, as it may be read off paper.
	answer(first, "recovery", strings.ToUpper(codes[0])).AssertOK().AssertJSONPath("status", "authenticated")

	second := browser(client, "Browser 2")
	passwordStep(t, second, "taylor@example.test")
	answer(second, "recovery", codes[0]).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")

	second.GetJSON("/login/challenge/recovery").AssertOK().
		AssertJSONPath("props.factor", "recovery").
		AssertJSONPath("props.authenticator", map[string]any{
			"factor": "recovery", "id": set, "name": "Recovery codes", "remaining": float64(7), "replace": true,
		}).
		AssertJSONPath("props.alternatives", []any{map[string]any{"factor": "totp", "id": app, "name": "Authenticator app"}})

	answer(second, "recovery", codes[1]).AssertOK()

	used := loggedOf(t, client, "recovery_code_used")
	if len(used) != 2 || used[0].Severity != "notice" || *used[0].Factor != "recovery" || *used[0].Meta != `{"remaining":7}` || *used[1].Meta != `{"remaining":6}` {
		t.Errorf("recovery_code_used was logged as %+v", used)
	}
	if signedInAs := loggedOf(t, client, "signed_in"); len(signedInAs) != 2 || *signedInAs[0].Meta != `{"factors":["password","recovery"]}` {
		t.Errorf("signed_in was logged as %+v", signedInAs)
	}
}

func TestARecoveryCodeIsSpentOnTheSetAsThePHPPackageWritesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, set := addRecoveryCodes(t, client, id)
	before := authenticatorOf(t, client, set)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "recovery", codes[3]).AssertOK()

	after := authenticatorOf(t, client, set)
	hashes := func(row authenticatorRow) []string {
		secret, err := crypt.DecryptString(client.Context(), *row.Secret)
		if err != nil {
			t.Fatal(err)
		}
		var list []string
		if err := json.Unmarshal([]byte(secret), &list); err != nil {
			t.Fatal(err)
		}

		return list
	}
	was, now := hashes(before), hashes(after)
	if !slices.Equal(now, slices.Delete(slices.Clone(was), 3, 4)) {
		t.Errorf("the set is %v, want the fourth hash of %v taken out", now, was)
	}
	if *after.Meta != `{"code_used_at":`+strconv.FormatInt(client.Now().Unix(), 10)+`}` {
		t.Errorf("the meta is %s", *after.Meta)
	}
	if after.LastUsedAt == nil || !strings.HasPrefix(*after.LastUsedAt, client.Now().UTC().Format("2006-01-02 15:04:05")) {
		t.Errorf("last used at %v", after.LastUsedAt)
	}
}

func TestTwoBrowsersWithTheSameRecoveryCodeAtOnceCantBothSignIn(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)
	first, second := browser(client, "Browser 1"), browser(client, "Browser 2")
	passwordStep(t, first, "taylor@example.test")
	passwordStep(t, second, "taylor@example.test")

	var raced atomic.Bool
	var meanwhile *webtest.Response
	keyring.OnConsumingForTest(t.Cleanup, func(context.Context) {
		if raced.CompareAndSwap(false, true) {
			meanwhile = answer(second, "recovery", codes[0])
		}
	})

	answer(first, "recovery", codes[0]).AssertUnprocessable()

	meanwhile.AssertOK()
	if used := loggedOf(t, client, "recovery_code_used"); len(used) != 1 {
		t.Errorf("one code was used %d times", len(used))
	}
}

func TestTwoSignInsSpendingOneCodeInOverlappingTransactionsCantBothPass(t *testing.T) {
	for _, factor := range []string{"totp", "recovery"} {
		t.Run(factor, func(t *testing.T) {
			// Each request's transaction is a real one, committed as it
			// goes, on PostgreSQL.
			client, php := sharedApp(t, quick())
			client.FreezeSecond()
			id, _ := userWithApp(t, client, "taylor@example.test")
			codes, _ := addRecoveryCodes(t, client, id)
			right := code(client, 0)
			if factor == "recovery" {
				right = codes[0]
			}
			first, second := browser(client, "Browser 1"), browser(client, "Browser 2")
			passwordStep(t, first, "taylor@example.test")
			passwordStep(t, second, "taylor@example.test")

			// The first holds the row inside its transaction, the code read
			// but not spent yet, while the second starts on the same code.
			holding, release := make(chan struct{}), make(chan struct{})
			var held atomic.Bool
			keyring.OnSpendingForTest(t.Cleanup, func(context.Context) {
				if held.CompareAndSwap(false, true) {
					close(holding)
					<-release
				}
			})

			firstDone, secondDone := make(chan *webtest.Response, 1), make(chan *webtest.Response, 1)
			go func() { firstDone <- answer(first, factor, right) }()
			select {
			case <-holding:
			case <-time.After(10 * time.Second):
				close(release)
				t.Fatal("the first answer never reached its transaction")
			}
			go func() { secondDone <- answer(second, factor, right) }()
			waited := php.waitingOnALock(false, nil)
			close(release)

			(<-firstDone).AssertOK()
			(<-secondDone).AssertUnprocessable()
			if !waited {
				t.Error("the second answer didn't wait for the first's row")
			}
			if signedIn(t, second) {
				t.Error("both browsers signed in with one code")
			}
		})
	}
}

func TestTheLastRecoveryCodeSignsInAndLeavesASetThatProvesNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Factors.RecoveryCodes = 1 }))
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "recovery", codes[0]).AssertOK()
	if rows := sessionRows(t, client); len(rows) != 1 || rows[0].Assurance != 2 {
		t.Errorf("the last code signed in as %+v, want AAL2", rows)
	}

	// The set is used up: it's no longer offered.
	again := browser(client, "Browser 2")
	passwordStep(t, again, "taylor@example.test")
	again.GetJSON("/login/challenge").AssertOK().AssertJSONPath("props.alternatives", []any{})
	again.WithoutRedirects().GetJSON("/login/challenge/recovery").AssertRedirect(site("/login/challenge"))
}

func TestRecoveryCodesHashedUnderAPreviousKeyStillWork(t *testing.T) {
	parallel(t)

	old := make([]byte, 32)
	for i := range old {
		old[i] = 'a'
	}
	client := newApp(t, quick(), laraveltest.Env(map[string]string{"APP_PREVIOUS_KEYS": "base64:" + base64.StdEncoding.EncodeToString(old)}))
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes := []string{"abcd-efgh-2345-6723-4567-abcd-ef", "bbbb-bbbb-bbbb-bbbb-bbbb-bbbb-bb"}
	var hashes []string
	for _, c := range codes {
		hashes = append(hashes, keyring.KeyedHashForTest(old, "recovery-codes", strings.ReplaceAll(c, "-", "")))
	}
	secret, _ := json.Marshal(hashes)
	addRecoverySet(t, client, id, string(secret))

	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answer(b, "recovery", codes[0]).AssertOK()

	// Spent, and the rest of the set stands.
	again := browser(client, "Browser 2")
	passwordStep(t, again, "taylor@example.test")
	answer(again, "recovery", codes[0]).AssertUnprocessable()
	answer(again, "recovery", codes[1]).AssertOK()
}

func TestAFortifyRecoveryCodeWorksOnceAndItsCaseCounts(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	encrypter, err := crypt.From(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Fortify's own form: 20 letters and digits.
	const fortify = "AbCdEfGhIj0123456789"
	addRecoverySet(t, client, id, `["`+keyring.KeyedHashForTest(encrypter.Keys()[0], "recovery-codes", fortify)+`"]`)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// A lowercased copy is a different code.
	answer(b, "recovery", strings.ToLower(fortify)).AssertUnprocessable()
	// Typed with the spaces and dashes it may be copied with.
	answer(b, "recovery", "AbCdEfGhIj-01234 56789").AssertOK()
}

// importedCodes are codes as another package showed them, which only kept
// their bcrypt hashes.
var importedCodes = []string{"aBcDeFgHi1-JkLmNoPqR2", "sTuVwXyZa3-bCdEfGhIj4"}

// addImportedCodes gives the user a set of importedCodes, by their bcrypt
// hashes, beside codes of Keyring's own.
func addImportedCodes(t testing.TB, client *laraveltest.Client, id int64) (own []string, set string) {
	t.Helper()

	var hashes []string
	for i, c := range importedCodes {
		hashed, err := hash.Hasher{Rounds: hash.MinRounds}.Make(c)
		if err != nil {
			t.Fatal(err)
		}
		// As PHP writes bcrypt, and as other languages do.
		hashes = append(hashes, []string{"$2y$", "$2b$"}[i]+hashed[4:])
	}
	imported, err := keyring.RecoverySecretForHashes(hashes)
	if err != nil {
		t.Fatal(err)
	}
	made, err := keyring.From[user](client.Context()).GenerateRecoveryCodes(client.Context())
	if err != nil {
		t.Fatal(err)
	}

	return made.Codes, addRecoverySet(t, client, id, strings.TrimSuffix(imported, "]")+","+strings.TrimPrefix(made.Secret, "["))
}

func TestARecoveryCodeImportedAsABcryptHashWorksOnceBesideKeyringsOwn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	own, _ := addImportedCodes(t, client, id)

	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	for _, wrong := range []string{"aBcDeFgHi1-JkLmNoPqR3", strings.ToLower(importedCodes[0]), "aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa"} {
		answer(b, "recovery", wrong).AssertUnprocessable()
	}
	answer(b, "recovery", " "+importedCodes[0]+"\n").AssertOK()

	for i, c := range []string{importedCodes[1], own[0]} {
		again := browser(client, "Browser "+strconv.Itoa(i+2))
		passwordStep(t, again, "taylor@example.test")
		answer(again, "recovery", importedCodes[0]).AssertUnprocessable()
		answer(again, "recovery", c).AssertOK()
	}

	used := loggedOf(t, client, "recovery_code_used")
	if len(used) != 3 || *used[0].Meta != `{"remaining":9}` || *used[2].Meta != `{"remaining":7}` {
		t.Errorf("recovery_code_used was logged as %+v", used)
	}
}

func TestTwoBrowsersWithTheSameImportedRecoveryCodeAtOnceCantBothSignIn(t *testing.T) {
	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	addImportedCodes(t, client, id)
	first, second := browser(client, "Browser 1"), browser(client, "Browser 2")
	passwordStep(t, first, "taylor@example.test")
	passwordStep(t, second, "taylor@example.test")

	var raced atomic.Bool
	var meanwhile *webtest.Response
	keyring.OnConsumingForTest(t.Cleanup, func(context.Context) {
		if raced.CompareAndSwap(false, true) {
			meanwhile = answer(second, "recovery", importedCodes[0])
		}
	})

	answer(first, "recovery", importedCodes[0]).AssertUnprocessable()

	meanwhile.AssertOK()
	if used := loggedOf(t, client, "recovery_code_used"); len(used) != 1 {
		t.Errorf("one code was used %d times", len(used))
	}
}

func TestOnlyBcryptHashesCanBeImportedAsRecoveryCodes(t *testing.T) {
	parallel(t)

	hashed, err := hash.Hasher{Rounds: hash.MinRounds}.Make(importedCodes[0])
	if err != nil {
		t.Fatal(err)
	}
	// One that's there twice would make its code work twice.
	secret, err := keyring.RecoverySecretForHashes([]string{hashed, hashed})
	if err != nil {
		t.Fatal(err)
	}
	var imported []string
	if err := json.Unmarshal([]byte(secret), &imported); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(imported, []string{hashed}) {
		t.Error("expected the original hash exactly once")
	}
	for _, refused := range []string{
		"", importedCodes[0], strings.Repeat("a", 64), hashed[:59], hashed + "\n", "$2y$99$" + hashed[7:],
		"$argon2id$v=19$m=1024,t=1,p=1$c29tZXNhbHQ$RdescudvJCsgt3ub+b7dWRWJTmaaJObG",
	} {
		if secret, err := keyring.RecoverySecretForHashes([]string{hashed, refused}); err == nil {
			t.Errorf("%q was imported as %s", refused, secret)
		}
	}
}

func TestSHA256AndSHA512AppsSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()

	for _, c := range []struct {
		algorithm totp.Algorithm
		key       string
		secret    string
	}{
		{totp.SHA256, "12345678901234567890123456789012", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA===="},
		{totp.SHA512, "1234567890123456789012345678901234567890123456789012345678901234", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA="},
	} {
		email := string(c.algorithm) + "@example.test"
		id := createUser(t, client, email)
		addApp(t, client, id, c.secret, string(c.algorithm))
		b := browser(client, "Browser 1")
		passwordStep(t, b, email)
		step := totp.Timestep(client.Now())

		// A SHA-1 code for the same key is wrong.
		answer(b, "totp", totp.Code([]byte(c.key), totp.SHA1, step)).AssertUnprocessable()
		answer(b, "totp", totp.Code([]byte(c.key), c.algorithm, step)).AssertOK()
	}

	// A digest that isn't RFC 6238's matches nothing.
	id := createUser(t, client, "md5@example.test")
	addApp(t, client, id, appSecret, "md5")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "md5@example.test")
	answer(b, "totp", code(client, 0)).AssertUnprocessable()
}

func TestASecretTooShortToBeOneMatchesNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()

	// Empty and short keys, with the codes anyone could work out for them.
	for i, c := range []struct{ secret, key string }{{"A", ""}, {"=", ""}, {"GEZDGNBVGY3TQOJ", "123456789"}} {
		email := "short" + strconv.Itoa(i) + "@example.test"
		id := createUser(t, client, email)
		addApp(t, client, id, c.secret, "sha1")
		b := browser(client, "Browser 1")
		passwordStep(t, b, email)

		answer(b, "totp", totp.Code([]byte(c.key), totp.SHA1, totp.Timestep(client.Now()))).AssertUnprocessable()
	}
}

func TestAPendingLoginEndsAfterPendingLogins(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	client.Travel(9*time.Minute + 59*time.Second)
	b.GetJSON("/login/challenge").AssertOK()

	client.Travel(2 * time.Second)
	b.GetJSON("/login/challenge").AssertUnprocessable().
		AssertExactJSON(map[string]any{
			"message":  "Your sign in timed out. Please start again.",
			"errors":   map[string]any{"email": []any{"Your sign in timed out. Please start again."}},
			"page":     "login",
			"redirect": site("/login"),
			"reason":   "expired",
		})
	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")
	if signedIn(t, b) {
		t.Error("a pending login signed in after it ended")
	}
}

func TestAPendingLoginEndsWhenThePasswordChanges(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	hashed, err := hash.Make(client.Context(), "a new password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": hashed}); err != nil {
		t.Fatal(err)
	}

	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")
	if signedIn(t, b) {
		t.Error("a pending login signed in after the password changed")
	}
}

func TestAPendingLoginForAUserWhoIsGoneDoesntStand(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	if _, err := db.Table("users").Where("id", "=", id).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}

	b.GetJSON("/login/challenge").AssertUnprocessable().AssertJSONPath("page", "login")
	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")
}

func TestTheChallengeWithoutAPasswordFirstNamesTheLoginPage(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.GetJSON("/login/challenge").AssertUnprocessable().
		AssertJSONPath("page", "login").
		AssertJSONPath("redirect", site("/login")).
		AssertJSONPath("errors.email.0", "Your sign in timed out. Please start again.")
	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")

	// A browser is sent there, with the error for the form.
	b.WithHeader("Accept", "text/html").WithoutRedirects().Get("/login/challenge").
		AssertRedirect(site("/login")).
		AssertInvalidMessage("email", "Your sign in timed out. Please start again.")
}

func TestASignedInBrowserAtTheChallengeIsSentToTheSitesRoot(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.WithHeader("Accept", "text/html").WithoutRedirects().Get("/login/challenge").AssertRedirect(site(""))
}

func TestAnotherUsersAppCantBeAimedAt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	_, taylors := userWithApp(t, client, "taylor@example.test")
	mallory := createUser(t, client, "mallory@example.test")
	addApp(t, client, mallory, otherSecret, "sha1")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "mallory@example.test")

	// Taylor's code, aimed at Taylor's app: an authenticator that isn't one
	// of the pending login's options is never checked, so the code is
	// checked against Mallory's own app, and is wrong for it.
	b.PostJSON("/login/challenge/totp", map[string]any{"code": code(client, 0), "authenticator": taylors}).AssertUnprocessable()
	if signedIn(t, b) {
		t.Fatal("Mallory signed in with Taylor's code")
	}

	// Taylor's step wasn't spent on Mallory's attempt.
	taylor := browser(client, "Browser 2")
	passwordStep(t, taylor, "taylor@example.test")
	answer(taylor, "totp", code(client, 0)).AssertOK()
}

func TestWithTwoAppsAnAnswerNamingNeitherIsntCheckedAgainstEither(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, first := userWithApp(t, client, "taylor@example.test")
	// The same secret on both, so a code checked against either would be
	// right.
	addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// No doubt which is meant with one, but with two an ID that's neither
	// isn't taken to mean the first.
	b.PostJSON("/login/challenge/totp", map[string]any{"code": code(client, 0), "authenticator": "neither"}).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "That didn't work. Check it and try again.")
	if signedIn(t, b) {
		t.Fatal("an answer naming neither app signed in")
	}

	b.PostJSON("/login/challenge/totp", map[string]any{"code": code(client, 0), "authenticator": first}).AssertOK().
		AssertJSONPath("status", "authenticated")
}

func TestSigningInAgainForgetsTheSignInHalfDoneFirst(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// A wrong password for someone else: the half done sign in is gone
	// all the same, so the app's code can't finish it.
	signIn(b, "other@example.test", wrong).AssertUnprocessable()

	b.GetJSON("/login/challenge").AssertUnprocessable().AssertJSONPath("page", "login")
	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")
	if signedIn(t, b) {
		t.Error("the sign in half done before signed in")
	}
}

func TestACopyOfTheSessionFromBeforeThePasswordHasNoPendingLogin(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	before := copyOf(t, client, b.GetJSON("/login").AssertOK().Cookie(sessionCookie(client)), "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// Whoever planted or copied the session ID before the password was
	// proved doesn't share the progress: it moved to a new ID. An answer
	// on the old one is refused before it's looked at, as the session it
	// names, and its CSRF token, are gone (Laravel for Go's 403, PHP's 419).
	before.GetJSON("/login/challenge").AssertUnprocessable().AssertJSONPath("page", "login")
	assertCSRFMismatch(answer(before, "totp", code(client, 0)))

	answer(b, "totp", code(client, 0)).AssertOK()
}

func TestTheSixthCodeInAMinuteIsRefusedEvenWhenRight(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	for range 5 {
		answer(b, "totp", "000000").AssertUnprocessable()
	}

	answer(b, "totp", code(client, 0)).AssertStatus(429).
		AssertJSONPath("errors.code.0", "Too many login attempts. Please try again in 60 seconds.")
	if signedIn(t, b) {
		t.Fatal("a refused code signed in")
	}
	if lockouts := loggedOf(t, client, "locked_out"); len(lockouts) != 1 || *lockouts[0].Factor != "totp" {
		t.Errorf("the lockout was logged as %+v", lockouts)
	}

	// Its lock is the factor's own: the password still gets through.
	passwordStep(t, browser(client, "Browser 2"), "taylor@example.test")

	// And a minute later the code does too.
	client.Travel(time.Minute)
	answer(b, "totp", code(client, 0)).AssertOK()
}

func TestFailuresInARowOnTheAppRefuseItUntilItsSetUpAgain(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 3
	}))
	client.FreezeSecond()
	_, app := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	for range 3 {
		answer(b, "totp", "000000").AssertUnprocessable()
	}

	type countRow struct {
		Authenticator string `db:"authenticator"`
		Failures      int64  `db:"failures"`
	}
	counted, err := db.Select[countRow](client.Context(), "select authenticator, failures from keyring_failure_counts where factor = 'totp'")
	if err != nil {
		t.Fatal(err)
	}
	if len(counted) != 1 || counted[0].Authenticator != app || counted[0].Failures != 3 {
		t.Errorf("the failures were counted as %+v, want 3 on the app", counted)
	}

	answer(b, "totp", code(client, 0)).AssertStatus(429).
		AssertJSONPath("errors.code.0", "Too many failed attempts. Sign in another way, then remove this sign-in method and add it again.").
		AssertJSONPath("reason", "factor_locked")

	// However long they wait, and the account isn't told it's locked: the
	// user signs in another way.
	client.Travel(time.Hour)
	later := browser(client, "Browser 2")
	passwordStep(t, later, "taylor@example.test")
	answer(later, "totp", code(client, 0)).AssertStatus(429)
	if locked := loggedOf(t, client, "account_locked"); len(locked) != 0 {
		t.Errorf("a second factor's failures were logged as %+v", locked)
	}
}

func TestLockAfterNeverHoldsAFactorThatOnlyComesSecond(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 2
		cfg.Limits.LockAfter = 1
	}))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// Two wrong codes lock the app for a minute: one lockout, enough to hold
	// a password.
	answer(b, "totp", "000000").AssertUnprocessable()
	answer(b, "totp", "000000").AssertUnprocessable()
	answer(b, "totp", code(client, 0)).AssertStatus(429)

	held, err := db.Table("keyring_failure_counts").WhereNotNull("locked_at").Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if held != 0 {
		t.Errorf("%d counts are held", held)
	}

	client.Travel(time.Minute)
	answer(b, "totp", code(client, 0)).AssertOK()
}

func TestAStrangerGuessingCodesCantLockTheOwnersBrowserOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Limits.PerAccount = 100
		cfg.Limits.Consecutive = 4
		cfg.Limits.ConsecutiveElsewhere = 2
	}))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	owner := browser(client, "Browser 1")
	passwordStep(t, owner, "taylor@example.test")
	answer(owner, "totp", code(client, 0)).AssertOK()
	owner.PostJSON("/logout", nil).AssertNoContent()

	stranger := browser(client, "Browser 2")
	passwordStep(t, stranger, "taylor@example.test")
	for range 2 {
		answer(stranger, "totp", "000000").AssertUnprocessable()
	}

	// The stranger has made the failures strangers may make, the right code
	// included.
	answer(stranger, "totp", code(client, 1)).AssertStatus(429)

	// The owner's browser has the rest.
	passwordStep(t, owner, "taylor@example.test")
	answer(owner, "totp", code(client, 1)).AssertOK()
}

func TestAnAnswerThatIsntACodeIsAValidationError(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.PostJSON("/login/challenge/totp", map[string]any{}).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "The code field is required.")
	// Nothing but what Laravel's TrimStrings trims, invisible characters
	// included, is no code at all.
	answer(b, "totp", "\u200b\u3000\u00ad\t").AssertUnprocessable().
		AssertJSONPath("errors.code.0", "The code field is required.")
	b.PostJSON("/login/challenge/totp", map[string]any{"code": 123456}).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "The code field must be a string.")
	answer(b, "totp", strings.Repeat("1", 17)).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "The code field must not be greater than 16 characters.")
	answer(b, "recovery", strings.Repeat("a", 65)).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "The code field must not be greater than 64 characters.")

	// None of them is a wrong code.
	if failed := loggedOf(t, client, "factor_failed"); len(failed) != 0 {
		t.Errorf("answers that aren't codes were logged as %d failures", len(failed))
	}
}

func TestCodesAreTrimmedAsLaravelTrimsThemBeforeTheyreCounted(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	codes, _ := addRecoveryCodes(t, client, id)

	// Longer than 16 characters with what's around it, which Laravel's
	// TrimStrings takes off first, a zero-width space included.
	first := browser(client, "Browser 1")
	passwordStep(t, first, "taylor@example.test")
	answer(first, "totp", strings.Repeat(" ", 20)+"\u200b"+code(client, 0)+"\t").AssertOK().
		AssertJSONPath("status", "authenticated")

	// And longer than 64.
	second := browser(client, "Browser 2")
	passwordStep(t, second, "taylor@example.test")
	second.PostJSON("/login/challenge/recovery", map[string]any{"code": strings.Repeat(" ", 70) + codes[0] + "\ufeff"}).AssertOK().
		AssertJSONPath("status", "authenticated")
}

func TestAFactorTheUserHasntGotGoesBackToTheDefault(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.WithoutRedirects().GetJSON("/login/challenge/recovery").AssertRedirect(site("/login/challenge"))
	b.WithoutRedirects().GetJSON("/login/challenge/sms").AssertRedirect(site("/login/challenge"))
	answer(b, "sms", "123456").AssertNotFound()
	// One the user hasn't got is aimed at nothing: a wrong code.
	answer(b, "recovery", "abcd-efgh-2345-6723-4567-abcd-ef").AssertUnprocessable()
	// Nothing to send for an authenticator app.
	b.PostJSON("/login/challenge/totp/send", map[string]any{}).AssertNotFound()
}

func TestThePageShowsTheAppAskedForAndAnAnswerGoesToTheOneShown(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	first := addApp(t, client, id, otherSecret, "sha1")
	// Added later, so offered after it.
	client.Travel(time.Second)
	second := addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.GetJSON("/login/challenge").AssertOK().
		AssertJSONPath("props.authenticator.id", first).
		AssertJSONPath("props.alternatives.0.id", second)

	// With two of a factor, an answer that names neither goes to the one
	// the page showed last.
	b.GetJSON("/login/challenge/totp?authenticator="+second).AssertOK().AssertJSONPath("props.authenticator.id", second)
	answer(b, "totp", code(client, 0)).AssertOK()
}

func TestTheAppAskedForInTheQueryIsTrimmedAsLaravelTrimsIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	addApp(t, client, id, otherSecret, "sha1")
	client.Travel(time.Second)
	second := addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.GetJSON("/login/challenge/totp?authenticator="+url.QueryEscape(" \u200b"+second+"\t ")).AssertOK().
		AssertJSONPath("props.authenticator.id", second)
}

func TestTheChallengeOffersToTrustTheDeviceWhereItWouldProveTwoFactors(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.GetJSON("/login/challenge").AssertOK().AssertJSONPath("props.canTrustDevice", true)
}

func TestASignInWhoseSecondFactorWentMeanwhileHasToStartAgain(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	_, app := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// The app is removed from elsewhere while the sign in waits for it.
	if _, err := db.Table("keyring_authenticators").Where("id", "=", app).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}

	b.GetJSON("/login/challenge").AssertUnprocessable().
		AssertJSONPath("page", "login").
		AssertJSONPath("errors.email.0", "Your account needs a sign-in method that isn't set up. Please contact support.").
		AssertJSONPath("reason", "unavailable")

	// Nothing is left of it: a code now finishes nothing.
	answer(b, "totp", code(client, 0)).AssertUnprocessable().AssertJSONPath("page", "login")
	if signedIn(t, b) {
		t.Error("a sign in signed in without its second factor")
	}
}

func TestAnAnswerAtSignInMeetsThePolicyAsItIsByThen(t *testing.T) {
	parallel(t)

	level := keyring.AAL2
	client := newApp(t, quick().Require(func(context.Context, *user, keyring.Attempt) keyring.Requirement {
		return level.Requirement()
	}))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// The policy asks for more since the password: the app's code is no
	// longer enough, as the PHP package asks it again on every answer.
	level = keyring.AAL3

	answer(b, "totp", code(client, 0)).AssertStatus(202).
		AssertJSONPath("status", "challenge").
		AssertJSONPath("page", "challenge")
	if signedIn(t, b) {
		t.Error("a sign in finished on the requirement it had at the password")
	}
}

func TestAnAuthenticatorKeyringCantCheckAddedMidSignInRefusesTheAnswer(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	// The PHP side adds a security key while the sign in waits for the app.
	addSecurityKey(t, client, id)

	answer(b, "totp", code(client, 0)).AssertUnprocessable().
		AssertJSONPath("errors.code.0", "Your account needs a sign-in method that isn't set up. Please contact support.").
		AssertJSONPath("reason", "unavailable")
	if signedIn(t, b) {
		t.Error("a sign in skipped a factor Keyring can't check")
	}
}

func TestBothChallengePagesWaitForTheSessionLock(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	client := newApp(t, quick())
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	res := signIn(b, "taylor@example.test", password).AssertStatus(202)
	holdSessionLock(t, client, sessionIDAt(t, res))

	assertWaitedForTheSessionLock(t, func() *webtest.Response { return b.GetJSON("/login/challenge") })
	assertWaitedForTheSessionLock(t, func() *webtest.Response { return b.Head("/login/challenge") })
	assertWaitedForTheSessionLock(t, func() *webtest.Response { return answer(b, "totp", code(client, 0)) })
}

func TestASignInAfterTheChallengeAnswersItsAlerts(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	at := client.Now().Add(-time.Minute)
	entry := logEntry(t, client, id, "second_factor_failed", ptr("totp"), ptr("203.0.113.9"), at)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "totp", code(client, 0)).AssertOK().
		AssertJSONPath("alerts", []any{map[string]any{"type": "second_factor_failed", "factor": "totp", "at": stamp(at), "ip": "203.0.113.9"}})

	if seenAt(t, client, entry) == nil {
		t.Error("the alert wasn't marked seen")
	}
}
