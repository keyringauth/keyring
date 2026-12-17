package keyring_test

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/hash"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

// Forgotten passwords: /forgot-password and /reset-password, with the
// links kept in Laravel's password_reset_tokens table.

// resetToken is a reset link's token, as Laravel makes them.
const resetToken = "4c8a5b1e7d0f3a9b2c6e8d1f0a3b5c7e9d2f4a6b8c0e1d3f5a7b9c2e4d6f8a1b"

// storeResetLink keeps a reset link for the address as the PHP side keeps
// one, made ago before now.
func storeResetLink(t testing.TB, client *laraveltest.Client, email, token string, ago time.Duration) {
	t.Helper()

	hashed, err := hash.Make(client.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	made := date.Now(client.Context()).UTC().Truncate(time.Second).Add(-ago)
	if _, err := db.Table("password_reset_tokens").Where("email", "=", email).Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	if err := db.Table("password_reset_tokens").Insert(client.Context(), db.Values{"email": email, "token": hashed, "created_at": made}); err != nil {
		t.Fatal(err)
	}
}

// resetting is the reset form for the address and token, with a new
// password.
func resetting(email, token, chosen string) map[string]any {
	return map[string]any{"token": token, "email": email, "password": chosen, "password_confirmation": chosen}
}

// resetRows are the password_reset_tokens rows' addresses.
func resetRows(t testing.TB, client *laraveltest.Client) []string {
	t.Helper()

	emails, err := db.Table("password_reset_tokens").OrderBy("email").Pluck[string](client.Context(), "email")
	if err != nil {
		t.Fatal(err)
	}

	return emails
}

var resetLinkShape = regexp.MustCompile(`^/reset-password/([0-9a-f]{64})\?email=taylor%40example\.test$`)

// resetLinkIn is the path and query of the reset link in an email, or "".
func resetLinkIn(email *mail.Email, root string) string {
	at := strings.Index(email.Text, "Reset Password: "+root)
	if at < 0 {
		return ""
	}
	link, _, _ := strings.Cut(email.Text[at+len("Reset Password: "+root):], "\n")

	return link
}

func TestTheForgotPasswordPageShowsAFlashedStatus(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))

	browser(client, "Browser 1").GetJSON("/forgot-password").AssertOK().AssertExactJSON(map[string]any{
		"page": "forgot-password", "props": map[string]any{"status": nil},
	})
	browser(client, "Browser 1").GetJSON("/login").AssertJSONPath("props.canResetPassword", true)
}

func TestAnAddressWithAnAccountIsEmailedALinkAndOneWithoutGetsTheSameAnswer(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	for _, email := range []string{" Taylor@Example.test ", "nobody@example.test"} {
		b.PostJSON("/forgot-password", map[string]any{"email": email}).AssertOK().AssertExactJSON(map[string]any{
			"status":  "reset-link-sent",
			"message": "If that address has an account, we've emailed a link to reset the password.",
		})
	}

	if sent := sentTo(fake, "nobody@example.test"); len(sent) != 0 {
		t.Errorf("an address nobody has was sent %v", sent)
	}
	sent := sentTo(fake, "taylor@example.test")
	if len(sent) != 1 || sent[0].Subject != "Reset your password" {
		t.Fatalf("the address was sent %v, want its reset link", sent)
	}
	link := resetLinkIn(sent[0], appURL(client))
	match := resetLinkShape.FindStringSubmatch(link)
	if match == nil {
		t.Fatalf("the link is %q", link)
	}
	if !strings.Contains(sent[0].Text, "This password reset link will expire in 60 minutes.\n\nIf you did not request a password reset, no further action is required.") {
		t.Errorf("the email says %q", sent[0].Text)
	}

	// Kept as the PHP side keeps it: the token's bcrypt hash, and when.
	type row struct {
		Token     string `db:"token"`
		CreatedAt string `db:"created_at"`
	}
	stored, err := db.SelectOne[row](client.Context(), "select token, cast(created_at as "+textCast(client.Context())+") as created_at from password_reset_tokens where email = 'taylor@example.test'")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored.Token, "$2y$") || !hash.Check(match[1], stored.Token) {
		t.Errorf("the token is kept as %q", stored.Token)
	}
	if !strings.HasPrefix(stored.CreatedAt, client.Now().UTC().Format(time.DateTime)) {
		t.Errorf("it was made at %q", stored.CreatedAt)
	}

	// The page the link opens has what it posts back.
	b.GetJSON(link).AssertOK().AssertExactJSON(map[string]any{
		"page": "reset-password", "props": map[string]any{"token": match[1], "email": "taylor@example.test"},
	})
}

func TestAnotherLinkIsntSentWithinAMinute(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()
	client.Travel(59 * time.Second)
	b.PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()
	if sent := sentTo(fake, "taylor@example.test"); len(sent) != 1 {
		t.Fatalf("%d links were sent within a minute", len(sent))
	}

	client.Travel(2 * time.Second)
	b.PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()
	sent := sentTo(fake, "taylor@example.test")
	if len(sent) != 2 {
		t.Fatalf("%d links were sent, want another after the minute", len(sent))
	}

	// The new link replaces the old.
	first := resetLinkShape.FindStringSubmatch(resetLinkIn(sent[0], appURL(client)))[1]
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", first, fresh)).AssertUnprocessable()
	if rows := resetRows(t, client); len(rows) != 1 {
		t.Errorf("the table has %v", rows)
	}
}

func TestSomethingThatIsntAnAddressIsRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	b := browser(client, "Browser 1")

	b.PostJSON("/forgot-password", map[string]any{"email": "not an address"}).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"The email field must be a valid email address."})
	b.PostJSON("/forgot-password", map[string]any{}).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"The email field is required."})
	b.PostJSON("/forgot-password", map[string]any{"email": strings.Repeat("a", 250) + "@example.test"}).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{
			"The email field must be a valid email address.",
			"The email field must not be greater than 255 characters.",
		})
	b.PostJSON("/forgot-password", map[string]any{"email": 12}).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"The email field must be a string.", "The email field must be a valid email address."})
	b.PostJSON("/reset-password", map[string]any{}).
		AssertUnprocessable().
		AssertJSONPath("errors.token", []any{"The token field is required."}).
		AssertJSONPath("errors.email", []any{"The email field is required."}).
		AssertJSONPath("errors.password", []any{"The password field is required."})
}

func TestALinkThePHPSideStoredResetsThePasswordOnceAndSignsEverySessionOut(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, withDevices))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	trustEveryDevice(t, client)
	storeResetLink(t, client, "taylor@example.test", resetToken, time.Minute)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("Taylor@Example.test", resetToken, fresh)).
		AssertOK().
		AssertExactJSON(map[string]any{
			"status":   "password-reset",
			"message":  "Your password has been reset. Please sign in.",
			"page":     "login",
			"redirect": site("/login"),
		})

	// Signed out everywhere, nobody signed in, and the link used up.
	assertSignedOut(t, earlier.GetJSON("/user/sessions"))
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Errorf("the link is still kept: %v", rows)
	}
	if trusted := trustedDevices(t, client); len(trusted) != 0 {
		t.Errorf("devices %v are still trusted", trusted)
	}
	var reasons []string
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil {
			reasons = append(reasons, *row.EndReason)
		}
	}
	if len(reasons) != 1 || reasons[0] != "password_reset" {
		t.Errorf("the sessions ended for %v", reasons)
	}

	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertUnprocessable()
	signIn(browser(client, "Browser 4"), "taylor@example.test", fresh).AssertOK()
	browser(client, "Browser 5").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "another long passphrase here")).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"This password reset token is invalid."})

	reset := loggedOf(t, client, "password_reset")
	if len(reset) != 1 || reset[0].Severity != "notice" || metaOf(reset[0]) != `{"sign_in_locks_cleared":true}` {
		t.Errorf("the log has %+v", reset)
	}
	// Told, besides the notices of new devices.
	var subjects []string
	for _, sent := range queuedTo(fake, "taylor@example.test") {
		subjects = append(subjects, sent.Subject)
	}
	if !slices.Contains(subjects, "Your password was changed") {
		t.Errorf("the user was sent %v, want the password_changed notice", subjects)
	}
}

func TestAResetLinkIsRefusedLikeAnyBadOneAndTheLinkStillWorks(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	b := browser(client, "Browser 1")

	for _, form := range []map[string]any{
		resetting("taylor@example.test", strings.Repeat("f", 64), fresh),
		resetting("nobody@example.test", resetToken, fresh),
	} {
		b.PostJSON("/reset-password", form).
			AssertUnprocessable().
			AssertExactJSON(map[string]any{
				"message": "This password reset token is invalid.",
				"errors":  map[string]any{"email": []any{"This password reset token is invalid."}},
			})
	}
	refused := loggedOf(t, client, "link_refused")
	if len(refused) != 2 || refused[0].AuthenticatableID != nil || metaOf(refused[0]) != `{"link":"password_reset","reason":"token"}` {
		t.Errorf("the log has %+v", refused)
	}

	// The action's rules only once the token is accepted.
	b.PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "short")).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{"The password field must be at least 15 characters."})
	b.PostJSON("/reset-password", resetting("taylor@example.test", strings.Repeat("f", 64), "short")).
		AssertJSONPath("errors.email", []any{"This password reset token is invalid."})

	b.PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()
}

func TestAResetLinkOlderThanResetLinkForIsRefused(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 61*time.Minute)

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"This password reset token is invalid."})

	storeResetLink(t, client, "taylor@example.test", resetToken, 59*time.Minute)
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()
}

func TestARefusedResetTakesTheTimebox(t *testing.T) {
	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) { cfg.Timebox = 300 * time.Millisecond }))
	createUser(t, client, "taylor@example.test")

	started := time.Now()
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("nobody@example.test", resetToken, fresh)).AssertUnprocessable()
	if took := time.Since(started); took < 300*time.Millisecond {
		t.Errorf("an address nobody has was refused in %s", took)
	}
}

func TestAResetLiftsTheLockOfFailuresInARowOnThePassword(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, tight))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	for range 4 {
		signIn(b, "taylor@example.test", wrong).AssertStatus(422)
		client.Travel(61 * time.Second)
	}
	signIn(b, "taylor@example.test", password).AssertStatus(429)

	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	b.PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()

	signIn(b, "taylor@example.test", fresh).AssertOK()
}

func TestAResetUnlinksIdentityProvidersAndKeepsASecondFactor(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}))
	client.FreezeSecond()
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	totp := addTotp(t, client, id, 30)
	now := client.Now().UTC().Truncate(time.Second)
	for _, values := range []db.Values{
		{"id": "01kmlinkgithub000000000000", "factor": "sso", "name": "GitHub"},
		{"id": "01kmlinkgoogle000000000000", "factor": "sso", "name": "Google"},
	} {
		values["authenticatable_type"], values["authenticatable_id"] = `App\Models\User`, id
		values["confirmed_at"], values["created_at"], values["updated_at"] = now, now, now
		if err := db.Table("keyring_authenticators").Insert(client.Context(), values); err != nil {
			t.Fatal(err)
		}
	}
	// A failure in a row on a link, which goes with it.
	if err := db.Table("keyring_failure_counts").Insert(client.Context(), db.Values{
		"id": "01kmfailure000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "sso", "authenticator": "01kmlinkgithub000000000000", "failures": 1, "known_failures": 0,
		"created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()

	left, err := db.Table("keyring_authenticators").Pluck[string](client.Context(), "id")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0] != totp {
		t.Errorf("the account has %v, want its authenticator app alone", left)
	}
	if count, _ := db.Table("keyring_failure_counts").Count(client.Context()); count != 0 {
		t.Error("the link's failures in a row outlived it")
	}
	removed := loggedOf(t, client, "authenticator_removed")
	if len(removed) != 2 || *removed[0].Factor != "sso" || metaOf(removed[0]) != `{"name":"GitHub"}` || metaOf(removed[1]) != `{"name":"Google"}` {
		t.Errorf("the log has %+v", removed)
	}
	var subjects []string
	for _, sent := range queuedTo(fake, "taylor@example.test") {
		subjects = append(subjects, sent.Subject)
		if sent.Subject == "A sign-in method was removed" && !strings.HasPrefix(sent.Text, `"GitHub" was removed from your account.`) && !strings.HasPrefix(sent.Text, `"Google" was removed from your account.`) {
			t.Errorf("the notice says %q", sent.Text)
		}
	}
	if strings.Join(subjects, ", ") != "A sign-in method was removed, A sign-in method was removed, Your password was changed" {
		t.Errorf("the user was sent %v", subjects)
	}
}

func TestANewPasswordBcryptCantTakeIsRefusedOnceTheTokenIsAcceptedWithEveryRuleItBreaks(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{saving: func(input map[string]any) string { return input["password"].(string) }}))
	createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "with a \x00 in it")).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{
			"The password field must be at least 15 characters.",
			"The password can't contain a null character.",
		})

	if rows := resetRows(t, client); len(rows) != 1 {
		t.Error("a refused password used the link up")
	}
}

func TestAResetActionThatFailsAfterSavingStillSignsEverySessionOut(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{then: errors.New("an observer failed")}))
	createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	// On PostgreSQL and MySQL the write rolls back with the transaction that holds
	// the user's row, so nothing changed and nobody is signed out. SQLite
	// has no row lock, and the write stands.
	if db.From(client.Context()).Dialect() != db.SQLite {
		if matchesStored(t, client, fresh) || !signedIn(t, earlier) || len(resetRows(t, client)) != 1 {
			t.Error("a reset that rolled back still changed something")
		}

		return
	}
	if !matchesStored(t, client, fresh) {
		t.Fatal("the action didn't save")
	}
	if signedIn(t, earlier) {
		t.Error("a session from before the reset is still signed in")
	}
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Error("the link outlived the password it set")
	}
}

func TestAResetActionThatReturnsWithoutSavingIsAnError(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{skip: true}))
	createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)
}

func TestAResetVerifiesTheAddressWhereRegistrationHidesWhoHasAnAccount(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Features.Registration = true
		cfg.Features.EmailVerification = true
	}).CreateUsersWith(registrar{}))
	fake := mailtest.New(client)
	events := eventtest.New(client, eventtest.Only(keyring.Verified[user]{}))
	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()

	if verifiedAt(t, client, "taylor@example.test") == nil {
		t.Error("the address isn't verified")
	}
	events.AssertDispatchedTimes[keyring.Verified[user]](1)
	signIn(browser(client, "Browser 3"), "taylor@example.test", fresh).AssertOK()

	// Told, though nobody had verified the address before: the link went
	// there.
	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) < 1 || sent[0].Subject != "Your password was changed" {
		t.Errorf("the address was sent %v", sent)
	}
}

func TestAnAddressIsFoundByItsOwnColumnWhenUsersSignInByAnother(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) { cfg.Username = "name" }))
	client.FreezeSecond()
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()

	sent := sentTo(fake, "taylor@example.test")
	if len(sent) != 1 {
		t.Fatalf("the address was sent %v", sent)
	}
	token := resetLinkShape.FindStringSubmatch(resetLinkIn(sent[0], appURL(client)))[1]
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", token, fresh)).AssertOK()
	if !matchesStored(t, client, fresh) {
		t.Error("the password didn't change")
	}
}

func TestAResetLinkGoesFromTheLinkRootAndUnderThePrefix(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Prefix = "/account"
		cfg.LinkRoot = func(context.Context) string { return "https://mail.example.test" }
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	browser(client, "Browser 1").PostJSON("/account/forgot-password", map[string]any{"email": "taylor@example.test"}).AssertOK()

	sent := sentTo(fake, "taylor@example.test")
	if len(sent) != 1 || !regexp.MustCompile(`Reset Password: https://mail\.example\.test/account/reset-password/[0-9a-f]{64}\?email=taylor%40example\.test\n`).MatchString(sent[0].Text) {
		t.Errorf("the address was sent %v", sent)
	}
}

// The token is checked, the action run and the link used up under the
// lock on the user's sessions, so a second reset with the link finds it
// gone, however the two overlap.
func TestTwoResetsWithOneLinkAtOncePassOnce(t *testing.T) {
	inAction, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	client := newApp(t, passwords(passwordAction{before: func(context.Context) {
		once.Do(func() {
			close(inAction)
			<-release
		})
	}}))
	createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	first, second := make(chan int, 1), make(chan int, 1)
	go func() {
		first <- browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).Status
	}()
	select {
	case <-inAction:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the first reset never reached its action")
	}
	go func() {
		second <- browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "another long passphrase here")).Status
	}()
	time.Sleep(200 * time.Millisecond)
	close(release)

	if a, b := <-first, <-second; a != 200 || b != 422 {
		t.Errorf("the resets answered %d and %d, want 200 and 422", a, b)
	}
	if !matchesStored(t, client, fresh) {
		t.Error("the second reset's password was saved")
	}
}

// addressChangingUsers find a user by their address as auth.ModelUsers
// does, then change it to another, unverified, before Keyring takes the
// lock, as the application's own email change landing in between would.
type addressChangingUsers struct {
	auth.ModelUsers[user]
}

func (u addressChangingUsers) FindForLogin(ctx context.Context, login string) (*user, error) {
	found, err := u.ModelUsers.FindForLogin(ctx, login)
	if err != nil || found == nil {
		return found, err
	}
	_, err = db.Table("users").Where("id", "=", found.ID).Update(ctx, db.Values{"email": "elsewhere@example.test", "email_verified_at": nil})

	return found, err
}

// The link went to the address the account had when it was found; one
// that has changed since is refused like a bad token, rather than proved
// (and, where registration hides who has an account, verified) by a link
// never sent to it.
func TestAResetIsRefusedOnceTheAccountsAddressHasChanged(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Features.Registration = true
		cfg.Features.EmailVerification = true
	}).CreateUsersWith(registrar{}).FindUsersWith(addressChangingUsers{}))
	// PasswordReset's listeners run, verifiedByReset among them, so the
	// address staying unverified says something.
	events := eventtest.New(client, eventtest.Only(keyring.Verified[user]{}))
	createUser(t, client, "taylor@example.test")
	before := passwordHash(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).
		AssertUnprocessable().
		AssertJSONPath("errors.email", []any{"This password reset token is invalid."})

	if passwordHash(t, client, "elsewhere@example.test") != before {
		t.Error("the password changed")
	}
	if verifiedAt(t, client, "elsewhere@example.test") != nil {
		t.Error("the address the link never went to is verified")
	}
	events.AssertNotDispatched[keyring.Verified[user]]()
	if reset := loggedOf(t, client, "password_reset"); len(reset) != 0 {
		t.Errorf("the log has %+v, want no reset", reset)
	}
	if refused := loggedOf(t, client, "link_refused"); len(refused) != 1 {
		t.Errorf("the log has %+v, want the refused link", refused)
	}
}

// hidingRegistrations has registration hide who has an account, with
// addresses verified.
func hidingRegistrations(cfg *keyring.Config) {
	cfg.Features.Registration = true
	cfg.Features.EmailVerification = true
}

// movingAddress moves the address taylor@example.test to
// elsewhere@example.test, unverified.
func movingAddress(ctx context.Context) error {
	_, err := db.Table("users").Where("email", "=", "taylor@example.test").
		Update(ctx, db.Values{"email": "elsewhere@example.test", "email_verified_at": nil})

	return err
}

// A reset whose address changes once it's under way, too late to refuse
// it, still sets the password, uses the link up and signs everyone out,
// but proves nothing about the address the account has now: where
// registration hides who has an account, it isn't verified.
func TestAResetWhoseActionChangesTheAddressDoesntVerifyIt(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{before: func(ctx context.Context) {
		if err := movingAddress(ctx); err != nil {
			panic(err)
		}
	}}, hidingRegistrations).CreateUsersWith(registrar{}))
	events := eventtest.New(client, eventtest.Only(keyring.Verified[user]{}))
	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()

	if !hash.Check(fresh, passwordHash(t, client, "elsewhere@example.test")) {
		t.Error("the password didn't change")
	}
	if verifiedAt(t, client, "elsewhere@example.test") != nil {
		t.Error("the address the link never went to is verified")
	}
	events.AssertNotDispatched[keyring.Verified[user]]()
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Error("the link outlived the password it set")
	}
	if reset := loggedOf(t, client, "password_reset"); len(reset) != 1 {
		t.Errorf("the log has %+v, want the reset", reset)
	}
}

// listeningFirst is a package whose listener runs ahead of Keyring's, as
// a package registered before it.
type listeningFirst struct {
	listener laravel.Listener
}

func (p listeningFirst) Register(app *laravel.Registrar) error {
	app.Listeners(p.listener)

	return nil
}

func TestAResetWhoseAddressAListenerAheadChangesDoesntVerifyIt(t *testing.T) {
	parallel(t)

	ahead := laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		first := listeningFirst{laravel.ListenAtDispatch(func(ctx context.Context, _ keyring.PasswordReset[user]) error {
			return movingAddress(ctx)
		})}
		options.Packages = append([]laravel.Package{first}, options.Packages...)
	})
	client := newApp(t, passwords(passwordAction{}, hidingRegistrations).CreateUsersWith(registrar{}), ahead)
	events := eventtest.New(client, eventtest.Only(keyring.Verified[user]{}))
	browser(client, "Browser 1").PostJSON("/register", registration("taylor@example.test")).AssertOK()
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()

	if verifiedAt(t, client, "elsewhere@example.test") != nil {
		t.Error("the address the link never went to is verified")
	}
	events.AssertNotDispatched[keyring.Verified[user]]()
}

// A read back that fails after the action failed too is reported, as
// PHP's rescue() reports it, the action's failure being the one returned.
func TestAResetsFailedReadBackAfterAFailedActionIsReported(t *testing.T) {
	parallel(t)

	armed := &atomic.Bool{}
	client := newApp(t, passwords(passwordAction{then: errors.New("an observer failed"), after: func(context.Context) { armed.Store(true) }}).
		FindUsersWith(unreadableUsers{armed: armed}))
	createUser(t, client, "taylor@example.test")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500).
		AssertReportedWhere(func(err error) bool { return err.Error() == "the database went away" })
}

// A password saved and then not read back counts as saved once the action
// returned, as the PHP package's savedOver(unreadable: $wrote): every
// session is signed out and the link used up, and the reset fails.
func TestAResetSavedButNotReadBackStillSignsEverySessionOut(t *testing.T) {
	parallel(t)

	armed := &atomic.Bool{}
	client := newApp(t, passwords(passwordAction{after: func(context.Context) { armed.Store(true) }}).
		FindUsersWith(unreadableUsers{armed: armed}))
	createUser(t, client, "taylor@example.test")
	earlier := signedInBrowser(t, client, "Browser 1")
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertStatus(500)

	if !matchesStored(t, client, fresh) {
		t.Fatal("the action didn't save")
	}
	if signedIn(t, earlier) {
		t.Error("a session from before the reset is still signed in")
	}
	if rows := resetRows(t, client); len(rows) != 0 {
		t.Error("the link outlived the password it set")
	}
}

// A field of several words is named in messages as Laravel names it, with
// spaces: "email address" for email_address.
func TestMessagesNameAFieldAsLaravelDoes(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Email = "email_address"
		cfg.Username = "user_name"
	}))
	b := browser(client, "Browser 1")

	b.PostJSON("/forgot-password", map[string]any{}).AssertUnprocessable().
		AssertJSONPath("errors.email_address", []any{"The email address field is required."})
	b.PostJSON("/forgot-password", map[string]any{"email_address": strings.Repeat("a", 250) + "@example"}).AssertUnprocessable().
		AssertJSONPath("errors.email_address", []any{
			"The email address field must be a valid email address.",
			"The email address field must not be greater than 255 characters.",
		})
	b.PostJSON("/forgot-password", map[string]any{"email_address": 1}).AssertUnprocessable().
		AssertJSONPath("errors.email_address", []any{"The email address field must be a string.", "The email address field must be a valid email address."})
	b.PostJSON("/reset-password", map[string]any{"token": resetToken, "password": fresh}).AssertUnprocessable().
		AssertJSONPath("errors.email_address", []any{"The email address field is required."})

	b.PostJSON("/login", map[string]any{"password": password}).AssertUnprocessable().
		AssertJSONPath("errors.user_name", []any{"The user name field is required."})
	b.PostJSON("/login", map[string]any{"user_name": strings.Repeat("a", 256), "password": password}).AssertUnprocessable().
		AssertJSONPath("errors.user_name", []any{"The user name field must not be greater than 255 characters."})
}
