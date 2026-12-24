package keyring_test

import (
	"context"
	"encoding/json"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/str"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

func TestAPasswordSignsInAUserWithoutASecondFactorAndRecordsTheSession(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := browser(client, "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0")

	signIn(b, "taylor@example.test", password).
		AssertOK().
		AssertExactJSON(map[string]any{"status": "authenticated", "redirect": site("/dashboard"), "alerts": []any{}})

	rows := sessionRows(t, client)
	if len(rows) != 1 {
		t.Fatalf("there are %d records, want 1", len(rows))
	}
	row, now := rows[0], client.Now().Unix()
	types := []string{"sqlite:users", "pgsql:users", "mysql:users", "mariadb:users"}
	if row.UserID != strconv.FormatInt(id, 10) || !slices.Contains(types, row.UserType) || row.Guard != "web" {
		t.Errorf("the record is %s's under %s, guard %s", row.UserID, row.UserType, row.Guard)
	}
	if row.Assurance != 1 || row.Remembered || row.RevokedAt != nil {
		t.Errorf("the record is at level %d, remembered %v, revoked %v", row.Assurance, row.Remembered, row.RevokedAt)
	}
	if row.AuthenticatedAt != now || row.LastActivityAt != now || row.ExpiresAt != now+30*24*60*60 {
		t.Errorf("the record's times are %d, %d and %d, want %d and 30 days on", row.AuthenticatedAt, row.LastActivityAt, row.ExpiresAt, now)
	}
	if row.UserAgent == nil || *row.UserAgent != "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0" || row.IP == nil {
		t.Errorf("the record keeps the user agent %v and the IP %v", row.UserAgent, row.IP)
	}
	if len(row.ID) != 40 {
		t.Errorf("the record's ID is %q, want 40 random characters", row.ID)
	}

	res := b.GetJSON("/user/sessions").AssertOK().AssertJSONCount("sessions", 1).
		AssertJSONPath("sessions.0.name", "Firefox on Windows").
		AssertJSONPath("sessions.0.current", true).
		AssertJSONPath("sessions.0.remembered", false).
		AssertJSONPath("sessions.0.impersonated", false).
		AssertJSONPath("sessions.0.impersonator", nil).
		AssertJSONPath("sessions.0.signedInAt", time.Unix(now, 0).UTC().Format("2006-01-02T15:04:05+00:00"))

	handle := res.JSON[map[string][]map[string]any]()["sessions"][0]["id"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(handle) {
		t.Errorf("the session's handle is %q, want 64 lowercase hex characters", handle)
	}
	for _, c := range res.Header.Values("Set-Cookie") {
		if regexp.MustCompile(handle).MatchString(c) {
			t.Error("the session's handle is one of its cookies")
		}
	}
}

func TestTheHandleIsTheKeyedHashOfTheRecordAsThePHPPackageMakesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	handle := b.GetJSON("/user/sessions").JSON[map[string][]map[string]any]()["sessions"][0]["id"]

	// The PHP package's KeyedHash: HMAC-SHA256 keyed with HKDF-SHA256 of the
	// APP_KEY and keyring:session-handles.
	encrypter, err := crypt.From(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := keyring.KeyedHashForTest(encrypter.Keys()[0], "session-handles", sessionRows(t, client)[0].ID)
	if handle != want {
		t.Errorf("the handle is %v, want %s", handle, want)
	}
}

func TestSigningInMovesTheBrowserToANewSessionSoCookiesFromBeforeItAreNoUse(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	// Someone who kept the cookie from before the sign in, as in a session
	// fixation attack.
	fixed := copyOf(t, client, b.GetJSON("/login").AssertOK().Cookie(sessionCookie(client)), "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()

	if !signedIn(t, b) {
		t.Error("the browser isn't signed in")
	}
	if signedIn(t, fixed) {
		t.Error("a copy of the cookie from before the sign in is signed in")
	}
}

func TestTheAddressIsMatchedWithoutRegardToCaseOrSpaces(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "  Taylor@Example.TEST ", password).
		AssertOK().
		AssertJSONPath("status", "authenticated")
}

func TestTheAddressIsTrimmedAsLaravelTrimsItAndAPasswordIsnt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")

	// Laravel's TrimStrings takes invisible characters off too, such as a
	// zero-width space pasted with the address.
	signIn(browser(client, "Browser 1"), "\u200btaylor@example.test\ufeff", password).
		AssertOK().
		AssertJSONPath("status", "authenticated")
	signIn(browser(client, "Browser 2"), "\u200b\u00a0", password).
		AssertStatus(422).
		AssertJSONPath("errors.email.0", "The email field is required.")

	signIn(browser(client, "Browser 3"), "taylor@example.test", " "+password+" ").
		AssertStatus(422).
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")
}

func TestAWrongPasswordAndANameNobodyHasGetTheSameAnswerAfterTheSameWait(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Timebox = 150 * time.Millisecond
	}))
	createUser(t, client, "taylor@example.test")

	started := time.Now()
	wrongPassword := signIn(browser(client, "Browser 1"), "taylor@example.test", wrong).AssertStatus(422)
	if took := time.Since(started); took < 150*time.Millisecond {
		t.Errorf("a wrong password was refused in %s, inside the timebox", took)
	}

	started = time.Now()
	nobody := signIn(browser(client, "Browser 2"), "nobody@example.test", wrong).AssertStatus(422)
	if took := time.Since(started); took < 150*time.Millisecond {
		t.Errorf("a name nobody has was refused in %s, inside the timebox", took)
	}

	if !reflect.DeepEqual(wrongPassword.JSON[map[string]any](), nobody.JSON[map[string]any]()) {
		t.Errorf("a wrong password answers %s, and a name nobody has %s", wrongPassword.Body, nobody.Body)
	}
	nobody.AssertExactJSON(map[string]any{
		"reason":  "invalid_credentials",
		"message": "These credentials do not match our records.",
		"errors":  map[string]any{"email": []any{"These credentials do not match our records."}},
	})
}

func TestARefusalWaitsOutTheTimeboxEvenWhenTheClientHasGone(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Timebox = 150 * time.Millisecond
	}))
	createUser(t, client, "taylor@example.test")

	// A client that half-closes its connection cancels the request's
	// context, which mustn't cut the box short.
	gone := browser(client, "Browser 1").WithContext(func(ctx context.Context) context.Context {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()

		return cancelled
	})

	started := time.Now()
	signIn(gone, "taylor@example.test", wrong)
	if took := time.Since(started); took < 150*time.Millisecond {
		t.Errorf("a refusal to a client that's gone took %s, inside the timebox", took)
	}
}

func TestARightPasswordAnswersAtOnce(t *testing.T) {
	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Timebox = 2 * time.Second
	}))
	createUser(t, client, "taylor@example.test")

	started := time.Now()
	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	if took := time.Since(started); took >= 2*time.Second {
		t.Errorf("a sign in took %s, the whole timebox", took)
	}
}

func TestMissingFieldsAreA422NamingEachOne(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	browser(client, "Browser 1").PostJSON("/login", map[string]any{}).
		AssertStatus(422).
		AssertJSONPath("errors.email.0", "The email field is required.").
		AssertJSONPath("errors.password.0", "The password field is required.")

	browser(client, "Browser 1").PostJSON("/login", map[string]any{"email": "taylor@example.test"}).
		AssertStatus(422).
		AssertJSONMissingPath("errors.email").
		AssertJSONPath("errors.password.0", "The password field is required.")
}

func TestAUsernameLongerThan255CharactersIsA422(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())

	// 255 characters, some of them two bytes, is as long as it may be.
	longest := strings.Repeat("é", 100) + strings.Repeat("a", 142) + "@example.test"
	signIn(browser(client, "Browser 1"), longest, wrong).
		AssertStatus(422).
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	signIn(browser(client, "Browser 2"), "a"+longest, wrong).
		AssertStatus(422).
		AssertExactJSON(map[string]any{
			"message": "The email field must not be greater than 255 characters.",
			"errors":  map[string]any{"email": []any{"The email field must not be greater than 255 characters."}},
		})
}

func TestAPasswordLongerThanBcryptReadsNeverPassesOnItsStart(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")

	// Bcrypt reads 72 bytes: a password of exactly that many, then the same
	// with more after it, which bcrypt alone would let through.
	stored := strings.Repeat("correct horse battery staple ", 3)[:72]
	hashed, err := hash.Make(client.Context(), stored)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": hashed}); err != nil {
		t.Fatal(err)
	}

	signIn(browser(client, "Browser 1"), "taylor@example.test", stored+"and more").AssertStatus(422)
	signIn(browser(client, "Browser 2"), "taylor@example.test", stored).AssertOK()
}

func TestAPasswordAloneDoesntSignInAUserWithAnAuthenticatorApp(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 0)
	b := browser(client, "Browser 1")

	res := signIn(b, "taylor@example.test", password).
		AssertStatus(202).
		AssertExactJSON(map[string]any{"status": "challenge", "page": "challenge", "redirect": site("/login/challenge")})

	if signedIn(t, b) {
		t.Error("a password alone signed in a user with an authenticator app")
	}
	if rows := sessionRows(t, client); len(rows) != 0 {
		t.Errorf("a password alone recorded %d sessions", len(rows))
	}

	// The pending login, encrypted in the session as the PHP package's
	// AttemptStore keeps it.
	stored, ok := res.Request.Session().Value[string]("keyring.attempt.login")
	if !ok {
		t.Fatal("the session holds no pending login")
	}
	decrypted, err := crypt.DecryptString(client.Context(), stored)
	if err != nil {
		t.Fatal(err)
	}
	var pending map[string]any
	if err := json.Unmarshal([]byte(decrypted), &pending); err != nil {
		t.Fatal(err)
	}
	if pending["purpose"] != "login" || pending["guard"] != "web" || pending["user_id"] != float64(id) || pending["remember"] != false {
		t.Errorf("the pending login is %v", pending)
	}
	if pending["expires_at"] != float64(client.Now().Unix()+600) {
		t.Errorf("the pending login ends at %v, want ten minutes on", pending["expires_at"])
	}
	requirement, _ := pending["requirement"].(map[string]any)
	if requirement["factors"] != float64(2) || requirement["if_enrolled"] != true {
		t.Errorf("the pending login has to meet %v, want two factors", requirement)
	}
	verifications, _ := pending["verifications"].([]any)
	if len(verifications) != 1 || verifications[0].(map[string]any)["factor"] != "password" {
		t.Errorf("the pending login proved %v, want the password", verifications)
	}
}

func TestAuthenticatorsStoredUnderAnotherTypeRefuseTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 30)
	// As if Config.AuthenticatableType were a morph map's alias rather than
	// what the PHP side writes.
	if _, err := db.Table("keyring_authenticators").Update(client.Context(), db.Values{"authenticatable_type": "user"}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertStatus(500)

	client.AssertReported(keyring.ErrAuthenticatableTypeForTest)
	if signedIn(t, b) {
		t.Error("a user whose authenticator is under another type signed in on the password alone")
	}
	if rows := sessionRows(t, client); len(rows) != 0 {
		t.Errorf("the refused sign in recorded %d sessions", len(rows))
	}
}

func TestAnUnconfirmedAuthenticatorUnderAnotherTypeRefusesTheSignInToo(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 30)
	if _, err := db.Table("keyring_authenticators").Update(client.Context(), db.Values{"authenticatable_type": "user", "confirmed_at": nil}); err != nil {
		t.Fatal(err)
	}

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertStatus(500)
	client.AssertReported(keyring.ErrAuthenticatableTypeForTest)
}

func TestAnAuthenticatorAppTheAccountHasHadAWhileAsksForItToo(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 30)

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertStatus(202)
}

func TestAnAuthenticatorAddedWithoutThePasswordWhileNewAsksForNothingMore(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	authenticator := addTotp(t, client, id, 0)
	// Added from a session that didn't type the password, as the PHP
	// package marks it, and too new to count on.
	if _, err := db.Table("keyring_authenticators").Where("id", "=", authenticator).Update(client.Context(), db.Values{"meta": `{"added_without_password":true}`}); err != nil {
		t.Fatal(err)
	}

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
}

func TestAnUnconfirmedAuthenticatorAsksForNothingMore(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	authenticator := addTotp(t, client, id, 0)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", authenticator).Update(client.Context(), db.Values{"confirmed_at": nil}); err != nil {
		t.Fatal(err)
	}

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
}

func TestAnAuthenticatorKeyringCantCheckRefusesTheSignInRatherThanSkipIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	authenticator := addTotp(t, client, id, 30)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", authenticator).Update(client.Context(), db.Values{"factor": "carrier-pigeon"}); err != nil {
		t.Fatal(err)
	}
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).
		AssertStatus(422).
		AssertJSONPath("errors.email.0", "Your account needs a sign-in method that isn't set up. Please contact support.")
	if signedIn(t, b) {
		t.Error("the browser signed in on the password alone")
	}
}

func TestOpenSessionsUnderAnotherConnectionRefuseTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	now := client.Now().Unix()
	insertRecord(t, client, id, "postgres:users", now, now+3600, nil)
	b := browser(client, "Browser 1")

	if res := signIn(b, "taylor@example.test", password); res.Status != 500 {
		t.Errorf("a sign in beside a session under another connection answered %d, want 500", res.Status)
	}
	if signedIn(t, b) {
		t.Error("the browser signed in anyway")
	}
}

func TestEndedSessionsUnderAnotherConnectionDontRefuseTheSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	now := client.Now().Unix()
	ended := now - 10
	insertRecord(t, client, id, "postgres:users", now-100, now+3600, &ended)
	insertRecord(t, client, id, "postgres:users", now-100, now-1, nil)
	insertRecord(t, client, id, "postgres:teams", now-100, now+3600, nil)

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
}

func insertRecord(t testing.TB, client *laraveltest.Client, id int64, userType string, at, expires int64, revoked *int64) string {
	t.Helper()

	record := str.Random(40)
	err := db.Table("keyring_sessions").Insert(client.Context(), db.Values{
		"id": record, "user_id": strconv.FormatInt(id, 10), "user_type": userType, "guard": "web",
		"assurance": 1, "authenticated_at": at, "last_activity_at": at, "expires_at": expires,
		"revoked_at": revoked, "remembered": false,
	})
	if err != nil {
		t.Fatal(err)
	}

	return record
}

// changingUsers finds a user whose password hash changes between the
// password check and the sign in, as a password reset elsewhere would.
type changingUsers struct {
	auth.ModelUsers[user]
}

func (u changingUsers) Find(ctx context.Context, id string) (*user, error) {
	found, err := u.ModelUsers.Find(ctx, id)
	if found != nil {
		changed := "$2y$04$changedchangedchangedchangedchangedchangedchangedcha"
		found.Password = &changed
	}

	return found, err
}

func TestAPasswordChangedWhileSigningInEndsTheSignIn(t *testing.T) {
	parallel(t)

	k := quick()
	k.FindUsersWith(changingUsers{})
	client := newApp(t, k)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).
		AssertStatus(422).
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].RevokedAt == nil {
		t.Fatalf("the sign in left %v, want its record ended", rows)
	}
}

func TestASignedInBrowserAtTheLoginPageIsSentToTheSitesRoot(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()

	b.WithoutRedirects().GetJSON("/login").AssertFound().AssertHeader("Location", site(""))
	b.WithoutRedirects().PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password}).AssertFound()
}

func TestRedirectsToTheRootAreWrittenAsPHPWritesThem(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) { cfg.Home = "/" }))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	// Laravel's url('/') has no trailing slash, where urls.To keeps it.
	signIn(b, "taylor@example.test", password).AssertOK().AssertJSONPath("redirect", site(""))
	b.WithoutRedirects().GetJSON("/login").AssertFound().AssertHeader("Location", site(""))
	b.WithHeader("Accept", "text/html").WithoutRedirects().Post("/logout", url.Values{}).AssertFound().AssertHeader("Location", site(""))
}

func TestSigningInAgainEndsTheRecordTheBrowserWasOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		// The application signs the browser in as someone else, past the
		// guest middleware, as its own sign up might.
		route.Post("/sign-in-as-other", func(r *web.Request) *web.Response {
			other, err := auth.ModelUsers[user]{}.FindForLogin(r, "other@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := keyring.SignInForTest(r, other); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertOK()
	first := sessionRows(t, client)[0]

	b.PostJSON("/sign-in-as-other", map[string]any{}).AssertNoContent()

	rows := sessionRows(t, client)
	if len(rows) != 2 {
		t.Fatalf("there are %d records, want 2", len(rows))
	}
	for _, row := range rows {
		switch {
		case row.ID == first.ID && (row.EndReason == nil || *row.EndReason != "signed_in_again"):
			t.Errorf("the first record ended as %v, want signed_in_again", row.EndReason)
		case row.ID != first.ID && (row.RevokedAt != nil || row.UserID == first.UserID):
			t.Errorf("the new record is %v, want the other user's, open", row)
		}
	}
}

func TestTheGuardsOwnSignInIsRecordedWhenTheRequestIsDone(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), webRoutes(func(route *routing.Router) {
		route.Post("/own-sign-in", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := auth.Login(r, found, false); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()

	rows := sessionRows(t, client)
	if len(rows) != 1 || rows[0].Assurance != 0 || rows[0].RevokedAt != nil {
		t.Fatalf("the application's own sign in left %v, want one open record at no level", rows)
	}
	b.GetJSON("/user/sessions").AssertOK().AssertJSONPath("sessions.0.current", true)
}

func TestTheGuardsOwnSignInIsRecordedOnTheBrowsersKnownDevice(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices), webRoutes(func(route *routing.Router) {
		route.Post("/own-sign-in", func(r *web.Request) *web.Response {
			found, err := auth.ModelUsers[user]{}.FindForLogin(r, "taylor@example.test")
			if err != nil {
				return web.Fail(err)
			}
			if err := auth.Login(r, found, false); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	b.PostJSON("/own-sign-in", map[string]any{}).AssertNoContent()

	device := deviceOn(t, client, "Browser 1")
	for _, row := range sessionRows(t, client) {
		if row.RevokedAt == nil && text(row.DeviceID) != device {
			t.Errorf("the application's own sign in was recorded on device %q, want the browser's %q", text(row.DeviceID), device)
		}
	}
	if open := carriedOn(t, client); len(open) != 1 {
		t.Errorf("the open records are %v, want the application's own sign in's", open)
	}
}
