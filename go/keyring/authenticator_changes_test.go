package keyring_test

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/str"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Changes to sign-in methods as they meet what else goes on: what fails
// part way, what changes meanwhile, the locks they hold, and sign-in
// methods of factors Keyring for Go can't check.

// forgetting is an application that manages sign-in methods on a cache
// that can't keep when an account's browsers were forgotten.
func forgetting(t testing.TB, configure ...func(cfg *keyring.Config)) *laraveltest.Client {
	t.Helper()

	return managingWith(t, []laraveltest.Option{laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Cache = forgetfulCache{cache.NewMemoryStore()}
	})}, configure...)
}

// knownSince is when the account's browsers were last forgotten, or 0.
func knownSince(t testing.TB, client *laraveltest.Client, id int64) int64 {
	t.Helper()

	sum := sha1.Sum([]byte(`user:App\Models\User:` + itoa(id)))
	since, _, err := cache.Get[int64](client.Context(), "keyring:known-since:"+hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}

	return since
}

// unchecking is an application that manages sign-in methods without
// asking for a fresh verification first, which an account with a factor
// Keyring for Go can't check could never give it.
func unchecking(t testing.TB) *laraveltest.Client {
	t.Helper()

	return managing(t, func(cfg *keyring.Config) { cfg.ChangesMiddleware = nil })
}

// addUnchecked gives the user a confirmed authenticator of a factor
// Keyring for Go can't check, as the PHP side would add a security key,
// added daysAgo days ago, and returns its ID.
func addUnchecked(t testing.TB, client *laraveltest.Client, id int64, daysAgo int) string {
	t.Helper()

	key := addAuthenticator(t, client, id, db.Values{"factor": "security-key", "name": "Security key"})
	backdate(t, client, key, daysAgo)

	return key
}

func TestARemovalWhoseDevicesCantBeDistrustedRemovesNothingAndSaysNothing(t *testing.T) {
	parallel(t)

	client := forgetting(t, withDevices)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	other := addApp(t, client, id, otherSecret, "sha1")
	b := withApp(t, client, app)

	b.DeleteJSON("/user/authenticators/"+other, map[string]any{}).AssertStatus(500)

	rowOf2(t, client, other)
	if types := loggedTypes(t, client); count(types, "authenticator_removed") != 0 {
		t.Fatalf("a removal that was rolled back was logged: %v", types)
	}
}

func TestAnAddWhoseBrowsersCantBeForgottenSavesNothing(t *testing.T) {
	parallel(t)

	client := forgetting(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})

	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertStatus(500)

	if rows := managedRows(t, client, id); len(rows) != 0 {
		t.Fatalf("the add was saved: %+v", rows)
	}
	if types := loggedTypes(t, client); count(types, "authenticator_added") != 0 || count(types, "recovery_codes_generated") != 0 {
		t.Fatalf("%v", types)
	}
}

func TestAReplacementWhoseDevicesCantBeDistrustedSavesNothing(t *testing.T) {
	parallel(t)

	client := forgetting(t, withDevices, func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsExtraStep()
		cfg.ChangesMiddleware = nil
	})
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	old := addStep(t, client, id, "email-code", nil, 30)
	b := withPassword(t, client)

	// An emailed code is one per user: the new one replaces the old.
	b.PostJSON("/user/authenticators/email-code", map[string]any{}).AssertOK()
	b.PostJSON("/user/authenticators/email-code/confirm", map[string]any{"code": latestCode(t, fake, "taylor@example.test")}).AssertStatus(500)

	if rows := managedRows(t, client, id); len(rows) != 1 || rows[0].ID != old {
		t.Fatalf("the replacement was saved: %+v", rows)
	}
	if types := loggedTypes(t, client); count(types, "authenticator_added") != 0 || count(types, "authenticator_removed") != 0 {
		t.Fatalf("%v", types)
	}
}

func TestAnAddedMethodForgetsTheAccountsBrowsers(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})
	if since := knownSince(t, client, id); since != 0 {
		t.Fatalf("the browsers were forgotten at %d before anything was added", since)
	}

	client.Travel(time.Minute)
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()
	if since := knownSince(t, client, id); since != client.Now().Unix() {
		t.Fatalf("the browsers were forgotten at %d, want now", since)
	}

	// New recovery codes are upkeep: they forget nothing.
	client.Travel(time.Minute)
	b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertOK()
	b.PostJSON("/user/authenticators/recovery/confirm", map[string]any{}).AssertOK()
	if since := knownSince(t, client, id); since != client.Now().Add(-time.Minute).Unix() {
		t.Fatalf("new recovery codes forgot the browsers at %d", since)
	}
}

func TestSignInMethodsOffersRecoveryCodesOnlyWithSomethingToBackUp(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	enrollable := func() []any {
		return b.GetJSON("/methods").AssertOK().JSON[map[string]any]()["enrollable"].([]any)
	}
	if got := enrollable(); len(got) != 2 || got[0] != "passkey" || got[1] != "totp" {
		t.Fatalf("a password-only account is offered %v", got)
	}

	// A set left with nothing to back up can still be replaced, as the
	// confirm takes it.
	addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	if got := enrollable(); len(got) != 3 || got[2] != "recovery" {
		t.Fatalf("an account with recovery codes is offered %v", got)
	}
}

func TestRenamingOneRemovedMeanwhileIsA404(t *testing.T) {
	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	other := addApp(t, client, id, otherSecret, "sha1")
	b := withApp(t, client, app)

	keyring.OnUpdatingForTest(t.Cleanup, func(ctx context.Context) {
		if _, err := db.Table("keyring_authenticators").Where("id", "=", other).Delete(ctx); err != nil {
			t.Error(err)
		}
	})
	b.PatchJSON("/user/authenticators/"+other, map[string]any{"name": "Old phone", "default": true}).AssertNotFound()

	// Where the 404 rolled the lock's transaction back, the removal with
	// it, the row is as it was.
	if renamed, _ := db.Table("keyring_authenticators").Where("id", "=", other).Where("name", "=", "Old phone").Exists(client.Context()); renamed {
		t.Fatal("the removed one was renamed")
	}
	if row := rowOf2(t, client, app); row.IsDefault {
		t.Fatal("the default was unset for one that's gone")
	}
}

func TestMakingTheDefaultTheDefaultAgainAfterAnotherTookItLeavesOne(t *testing.T) {
	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	other := addApp(t, client, id, otherSecret, "sha1")
	if _, err := db.Table("keyring_authenticators").Where("id", "=", app).Update(client.Context(), db.Values{"is_default": true}); err != nil {
		t.Fatal(err)
	}
	b := withApp(t, client, app)

	// The request found the app as the default. A request making the other
	// one the default lands before this one takes the lock: it has to set
	// the app's flag itself, not take it as already set.
	keyring.OnUpdatingForTest(t.Cleanup, func(ctx context.Context) {
		if _, err := db.Table("keyring_authenticators").Where("id", "=", app).Update(ctx, db.Values{"is_default": false}); err != nil {
			t.Error(err)
		}
		if _, err := db.Table("keyring_authenticators").Where("id", "=", other).Update(ctx, db.Values{"is_default": true}); err != nil {
			t.Error(err)
		}
	})
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"default": true}).AssertOK()

	if !rowOf2(t, client, app).IsDefault || rowOf2(t, client, other).IsDefault {
		t.Fatal("the app isn't the only default")
	}
}

func TestAFactorKeyringForGoCantCheckFreezesTheAccount(t *testing.T) {
	parallel(t)

	client := unchecking(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	other := addApp(t, client, id, otherSecret, "sha1")
	backdate(t, client, other, 8)
	b := withApp(t, client, app)
	// The PHP side adds a security key now.
	addUnchecked(t, client, id, 0)

	b.DeleteJSON("/user/authenticators/"+other, map[string]any{}).AssertUnprocessable().AssertJSONPath("frozen.reason", "new-authenticator")
	rowOf2(t, client, other)
	b.GetJSON("/methods").AssertOK().AssertJSONPath("frozen.reason", "new-authenticator")
}

func TestRecoveryCodesStayWhileAFactorKeyringForGoCantCheckIsLeft(t *testing.T) {
	parallel(t)

	client := unchecking(t)
	id := createUser(t, client, "taylor@example.test")
	app := addApp(t, client, id, appSecret, "sha1")
	set := addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	addUnchecked(t, client, id, 8)
	b := withApp(t, client, app)

	b.DeleteJSON("/user/authenticators/"+app, map[string]any{"password": password}).AssertOK()

	// The PHP side's security key still has them to back it up.
	rowOf2(t, client, set)
}

func TestRecoveryCodesMadeMeanwhileAreKept(t *testing.T) {
	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})

	encrypted, err := crypt.EncryptString(client.Context(), `["`+strings.Repeat("0", 64)+`"]`)
	if err != nil {
		t.Fatal(err)
	}
	made := strings.ToLower(str.ULID())
	keyring.OnAddingForTest(t.Cleanup, func(ctx context.Context) {
		at := date.Now(ctx).UTC().Truncate(time.Second)
		if err := db.Table("keyring_authenticators").Insert(ctx, db.Values{
			"id": made, "authenticatable_type": `App\Models\User`, "authenticatable_id": id, "factor": "recovery", "name": "Recovery codes",
			"secret": encrypted, "confirmed_at": at, "created_at": at, "updated_at": at,
		}); err != nil {
			t.Error(err)
		}
	})

	res := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()
	if _, has := res.JSON[map[string]any]()["recoveryCodes"]; has {
		t.Fatal("codes that were never saved were shown")
	}
	if set := rowOf(t, client, id, "recovery"); set.ID != made {
		t.Fatal("the set made meanwhile was replaced")
	}
	if types := loggedTypes(t, client); count(types, "recovery_codes_generated") != 0 {
		t.Fatalf("%v", types)
	}
}

func TestAnswersWithSecretsAreNeverCached(t *testing.T) {
	parallel(t)

	client := managing(t)
	createUser(t, client, "taylor@example.test")
	b := withPassword(t, client)

	begun := b.PostJSON("/user/authenticators/totp", map[string]any{"password": password}).AssertOK().AssertHeaderContains("Cache-Control", "no-store")
	secret := begun.JSON[map[string]any]()["enrollment"].(map[string]any)["secret"].(string)
	confirmed := b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK().AssertHeaderContains("Cache-Control", "no-store")
	if codes, _ := confirmed.JSON[map[string]any]()["recoveryCodes"].([]any); len(codes) != 8 {
		t.Fatalf("%v", codes)
	}
	b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertOK().AssertHeaderContains("Cache-Control", "no-store")
}

func TestChangesWaitForTheOwnersLock(t *testing.T) {
	keyring.WaitForOwnerForTest(t.Cleanup, 100*time.Millisecond)
	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	other := addApp(t, client, id, otherSecret, "sha1")
	b := withApp(t, client, app)
	secret := beganApp(t, b, map[string]any{})

	// Another change to Taylor's sign-in methods or sessions holds their
	// lock.
	release, err := keyring.HoldOwnerForTest(client.Context(), &user{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertStatus(500)
	b.PatchJSON("/user/authenticators/"+other, map[string]any{"name": "Old phone"}).AssertStatus(500)
	b.DeleteJSON("/user/authenticators/"+other, map[string]any{}).AssertStatus(500)
	release()

	if rows := managedRows(t, client, id); len(rows) != 2 || rowOf2(t, client, other).Name != "Authenticator app" {
		t.Fatalf("a change went ahead without the lock: %+v", rows)
	}
	b.PatchJSON("/user/authenticators/"+other, map[string]any{"name": "Old phone"}).AssertOK()
}

func TestAChangeWaitsForThePHPSidesRowLock(t *testing.T) {
	// Without a fresh verification first: the app is added once the
	// browser has signed in with the password alone.
	client, php := sharedApp(t, quick(managingAuthenticators, func(cfg *keyring.Config) { cfg.ChangesMiddleware = nil }))
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	app := addApp(t, client, id, appSecret, "sha1")

	// The PHP side holds the user's row, as its own change does.
	php.holdUser(id)

	done := make(chan struct{})
	go func() {
		defer close(done)
		b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Old phone"}).AssertOK()
	}()
	if !php.waitingOnALock(false, done) {
		t.Error("the rename didn't wait for the user's row")
	}
	if rowOf2(t, client, app).Name != "Authenticator app" {
		t.Error("the rename was saved while the PHP side held the row")
	}
	php.exec("commit")
	<-done

	if rowOf2(t, client, app).Name != "Old phone" {
		t.Error("the rename wasn't saved once the row was let go")
	}
}

func TestConfirmingWithSignOutOthersEndsTheOtherSessions(t *testing.T) {
	parallel(t)

	t.Run("factor", func(t *testing.T) {
		client := managing(t)
		createUser(t, client, "taylor@example.test")
		elsewhere := withPassword(t, client)
		b := withPassword(t, client)
		secret := beganApp(t, b, map[string]any{"password": password})

		b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0), "sign_out_others": true}).AssertOK()
		if signedIn(t, elsewhere) {
			t.Error("the other session is still signed in")
		}
		if !signedIn(t, b) {
			t.Error("this session was signed out")
		}
		if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 1 {
			t.Errorf("%+v", revoked)
		}
	})

	t.Run("recovery", func(t *testing.T) {
		client := managing(t)
		id := createUser(t, client, "taylor@example.test")
		app := addApp(t, client, id, appSecret, "sha1")
		elsewhere := withApp(t, client, app)
		b := withApp(t, client, app)
		b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertOK()

		b.PostJSON("/user/authenticators/recovery/confirm", map[string]any{"sign_out_others": true}).AssertOK()
		if signedIn(t, elsewhere) {
			t.Error("the other session is still signed in")
		}
		if !signedIn(t, b) {
			t.Error("this session was signed out")
		}
	})
}

func TestAProofLetsNewRecoveryCodesReplaceTheSetAndFreezesTheAccountAgain(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	set := addRecoverySet(t, client, id, `["`+strings.Repeat("0", 64)+`"]`)
	backdate(t, client, set, 8)
	key := newPasskey(t)
	backdate(t, client, key.add(t, client, id, nil), 8)
	// A second app, added now: the account is frozen.
	addApp(t, client, id, otherSecret, "sha1")
	b := browser(client, "Browser 1")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()

	b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertUnprocessable().AssertJSONPath("frozen.reason", "new-authenticator")

	options := b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "replace", "target": "recovery"}).AssertOK().
		JSON[map[string]any]()["options"].(map[string]any)
	b.PostJSON("/user/authenticators/recovery", map[string]any{"proof": map[string]any{"factor": "passkey", "credential": key.assert(t, options)}}).AssertOK()
	b.GetJSON("/session-has?key=keyring.enrollment.recovery").AssertJSONPath("has", true)

	// The confirm is let past the freeze by the proof given as it began.
	client.Travel(2 * time.Minute)
	b.PostJSON("/user/authenticators/recovery/confirm", map[string]any{}).AssertOK()
	if now := rowOf(t, client, id, "recovery"); now.ID == set {
		t.Fatal("the established set wasn't replaced")
	}

	// Replacing a set the account counted on starts the freeze over.
	changed, _ := db.Table("keyring_sign_in_changes").WhereNotNull("changed_at").Count(client.Context())
	if changed != 1 {
		t.Fatalf("%d", changed)
	}
	until := client.Now().UTC().Add(7 * 24 * time.Hour).Format("2006-01-02T15:04:05+00:00")
	b.PatchJSON("/user/authenticators/"+app, map[string]any{"name": "Renamed"}).AssertUnprocessable().
		AssertJSONPath("frozen.reason", "recent-change").AssertJSONPath("frozen.until", until)
}

func TestThePasswordIsAskedForAgainWhenTheSecondFactorWentMeanwhile(t *testing.T) {
	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	b := withApp(t, client, app)
	// An established second factor: no password to begin.
	secret := beganApp(t, b, map[string]any{})

	keyring.OnAddingForTest(t.Cleanup, func(ctx context.Context) {
		if _, err := db.Table("keyring_authenticators").Where("id", "=", app).Delete(ctx); err != nil {
			t.Error(err)
		}
	})
	assertErrorOn(t, b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}), "password", "Enter your password to add this sign-in method.")

	if rows := managedRows(t, client, id); len(rows) != 0 {
		t.Fatalf("%+v", rows)
	}
	if refused := loggedOf(t, client, "enrollment_refused"); len(refused) != 1 || *refused[0].Meta != `{"reason":"password"}` {
		t.Fatalf("%+v", refused)
	}
}

func TestANewerPasskeyCantAnswerAProofsOptions(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	old := newPasskey(t)
	backdate(t, client, old.add(t, client, id, nil), 8)
	newer := newPasskey(t)
	newerID := newer.add(t, client, id, nil)
	newer.counter = 5
	b := browser(client, "Browser 1")
	signInWithPasskey(b, old.assert(t, loginOptions(t, b))).AssertOK()

	options := b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "remove", "target": app}).AssertOK().
		JSON[map[string]any]()["options"].(map[string]any)
	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": map[string]any{"factor": "passkey", "credential": newer.assert(t, options)}}),
		"proof", "That didn't prove it's you. Try again.")
	rowOf2(t, client, app)

	// Ineligible passkeys must be rejected before checkPasskey mutates them.
	if stored, _ := storedPasskey(t, client, newerID); stored.SignCount != 0 || stored.LastUsedAt != nil {
		t.Errorf("the ineligible passkey was mutated: %+v", stored)
	}
}

func TestAddingDoesNotCreateSecondDefaultWhenUnmanagedRowIsDefault(t *testing.T) {
	parallel(t)

	client := managing(t, func(cfg *keyring.Config) {
		cfg.ChangesMiddleware = []web.Middleware{}
	})
	id := createUser(t, client, "taylor@example.test")
	unknown := addAuthenticator(t, client, id, db.Values{
		"factor":        "made-up",
		"name":          "Unknown",
		"credential_id": "unknown-default",
		"is_default":    true,
	})
	b := withPassword(t, client)
	secret := beganApp(t, b, map[string]any{"password": password})
	b.PostJSON("/user/authenticators/totp/confirm", map[string]any{"code": codeFor(t, client, secret, 0)}).AssertOK()

	defaults, err := db.Table("keyring_authenticators").
		Where("authenticatable_id", "=", id).
		Where("is_default", "=", true).
		Count(client.Context())
	if err != nil {
		t.Fatal(err)
	}
	if defaults != 1 {
		t.Fatalf("got %d default rows, want 1", defaults)
	}
	if got := rowOf2(t, client, unknown); !got.IsDefault {
		t.Errorf("unmanaged default row lost is_default: %+v", got)
	}
}

func TestAProofAimedAtOneKeyTakesOnlyThatKeysAnswer(t *testing.T) {
	parallel(t)

	client := managing(t)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 8)
	first := newPasskey(t)
	firstID := first.add(t, client, id, nil)
	backdate(t, client, firstID, 8)
	second := newPasskey(t)
	secondID := second.add(t, client, id, nil)
	backdate(t, client, secondID, 8)
	// A second app, added now: the account is frozen.
	addApp(t, client, id, otherSecret, "sha1")
	b := browser(client, "Browser 1")
	signInWithPasskey(b, first.assert(t, loginOptions(t, b))).AssertOK()

	proofOptions := func() map[string]any {
		return b.PostJSON("/user/authenticators/passkey/proof-options", map[string]any{"action": "remove", "target": app}).AssertOK().
			JSON[map[string]any]()["options"].(map[string]any)
	}

	assertErrorOn(t, b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": map[string]any{"factor": "passkey", "authenticator": firstID, "credential": second.assert(t, proofOptions())}}),
		"proof", "That didn't prove it's you. Try again.")
	rowOf2(t, client, app)

	b.DeleteJSON("/user/authenticators/"+app, map[string]any{"proof": map[string]any{"factor": "passkey", "authenticator": secondID, "credential": second.assert(t, proofOptions())}}).AssertOK()
}
