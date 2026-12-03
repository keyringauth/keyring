package keyring_test

import (
	"context"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/str"

	"github.com/keyringphp/keyring/go/keyring"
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

func TestSignInMethodsOffersRecoveryCodesOnlyWithSomethingToBackUp(t *testing.T) {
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

func TestAFactorKeyringForGoCantCheckFreezesTheAccount(t *testing.T) {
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
