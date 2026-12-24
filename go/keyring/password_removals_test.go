package keyring_test

import (
	"context"
	"strings"
	"testing"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

// Removing the password: the user's own DELETE /user/password, and the
// application's Keyring.ForceRemovePassword.

// removing is an application with password changes on, where emailed
// codes sign users in, so a user who removes their password still has a
// way in.
func removing(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, *mailtest.Fake) {
	t.Helper()

	client := newApp(t, passwords(passwordAction{}, append([]func(cfg *keyring.Config){signingInByEmailToo}, configure...)...))

	return client, mailtest.New(client)
}

// removal is the form that removes the password.
func removal(current string) map[string]any {
	return map[string]any{"current_password": current}
}

func TestRemovingThePasswordSignsTheOthersOutAndTellsTheUser(t *testing.T) {
	parallel(t)

	client, fake := removing(t)
	createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")
	elsewhere := signedInBrowser(t, client, "Browser 2")

	here.DeleteJSON("/user/password", removal(password)).AssertOK().
		AssertExactJSON(map[string]any{"status": "password-removed", "message": "Your password has been removed."})

	if passwordHash(t, client, "taylor@example.test") != "" {
		t.Fatal("the password is still there")
	}
	if !signedIn(t, here) {
		t.Fatal("the browser that removed it was signed out")
	}
	assertSignedOut(t, elsewhere.GetJSON("/user/sessions"))
	signIn(browser(client, "Browser 3"), "taylor@example.test", password).AssertUnprocessable().AssertJSONPath("reason", "invalid_credentials")

	if removed := loggedOf(t, client, "password_removed"); len(removed) != 1 || removed[0].Severity != "notice" {
		t.Fatalf("the log has %+v, want password_removed, a notice", removed)
	}
	ended := 0
	for _, row := range sessionRows(t, client) {
		if row.EndReason != nil && *row.EndReason == "password_removed" {
			ended++
		}
	}
	if ended != 1 {
		t.Errorf("%d sessions ended as password_removed, want the other browser's", ended)
	}
	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 || sent[0].Subject != "Your password was removed" || !strings.HasPrefix(sent[0].Text, "The password for your account was just removed.") {
		t.Errorf("the user was sent %v, want the password_removed notice", sent)
	}
}

func TestRemovingThePasswordIsRefusedWhenNothingLeftCouldSignIn(t *testing.T) {
	parallel(t)

	client, _ := removing(t, func(cfg *keyring.Config) { cfg.Factors.EmailCodes = nil })
	id := createUser(t, client, "taylor@example.test")
	addAppAgo(t, client, id, 30)
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	b.DeleteJSON("/user/password", removal(password)).AssertUnprocessable().AssertExactJSON(map[string]any{
		"message": "You need to keep at least one way to sign in that meets your account's security requirements.",
		"errors":  map[string]any{"password": []any{"You need to keep at least one way to sign in that meets your account's security requirements."}},
	})

	refused := loggedOf(t, client, "password_removal_refused")
	if len(refused) != 1 || *refused[0].Factor != "password" || metaOf(refused[0]) != `{"reason":"last_factor"}` {
		t.Fatalf("the log has %+v", refused)
	}
	if passwordHash(t, client, "taylor@example.test") == "" {
		t.Fatal("the password was removed")
	}
}

func TestRemovingAnEstablishedPasswordIsRefusedWhileTheAccountIsFrozen(t *testing.T) {
	parallel(t)

	client, _ := removing(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	addApp(t, client, id, appSecret, "sha1")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	res := b.DeleteJSON("/user/password", removal(password)).AssertUnprocessable()

	res.AssertJSONPath("frozen.reason", "new-authenticator").AssertJSONPath("frozen.skip", []any{})
	if body := res.JSON[map[string]any](); body["errors"].(map[string]any)["password"] == nil {
		t.Fatalf("%v", body)
	}
	if refused := loggedOf(t, client, "password_removal_refused"); len(refused) != 1 || metaOf(refused[0]) != `{"reason":"frozen"}` {
		t.Fatalf("the log has %+v", refused)
	}
}

func TestRemovingAnEstablishedPasswordStartsTheFreezeOver(t *testing.T) {
	parallel(t)

	client, _ := removing(t)
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.DeleteJSON("/user/password", removal(password)).AssertOK()

	changed, err := db.Table("keyring_sign_in_changes").Where("authenticatable_id", "=", id).Value[*string](client.Context(), "changed_at")
	if err != nil || changed == nil {
		t.Fatalf("the freeze didn't start over: %v %v", changed, err)
	}
}

func TestAWrongCurrentPasswordIsRefusedAsAWrongProofAndNothingIsRemoved(t *testing.T) {
	parallel(t)

	client, _ := removing(t)
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.DeleteJSON("/user/password", removal(wrong)).AssertUnprocessable().AssertExactJSON(map[string]any{
		"message": "The password is incorrect.",
		"errors":  map[string]any{"current_password": []any{"The password is incorrect."}},
		"reason":  "invalid_proof",
	})
	b.DeleteJSON("/user/password", map[string]any{}).AssertUnprocessable().AssertJSONPath("errors.current_password.0", "The current password field is required.")
	b.DeleteJSON("/user/password", map[string]any{"current_password": password, "sign_out_others": "perhaps"}).AssertUnprocessable().
		AssertJSONPath("errors.sign_out_others.0", "The sign out others field must be true or false.")

	if passwordHash(t, client, "taylor@example.test") == "" {
		t.Fatal("the password was removed")
	}
}

func TestOnceThePasswordIsGoneRemovingItIsA404AndANewOneCanBeSet(t *testing.T) {
	parallel(t)

	client, _ := removing(t)
	id := createUser(t, client, "taylor@example.test")
	addAppAgo(t, client, id, 8)
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertStatus(202)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": codeFor(t, client, appSecret, 0)}).AssertOK()
	b.DeleteJSON("/user/password", removal(password)).AssertOK()

	b.DeleteJSON("/user/password", removal(password)).AssertNotFound()
	b.PutJSON("/user/password", map[string]any{"password": fresh, "password_confirmation": fresh}).AssertOK().AssertJSONPath("status", "password-updated")
}

func TestForcingThePasswordOffSignsOutEverySessionAndTellsTheUser(t *testing.T) {
	parallel(t)

	client, fake := removing(t)
	id := createUser(t, client, "taylor@example.test")
	here := signedInBrowser(t, client, "Browser 1")

	removed, err := keyring.From[user](client.Context()).ForceRemovePassword(client.Context(), loadUser(t, client, id))
	if err != nil || !removed {
		t.Fatalf("removed %v, %v", removed, err)
	}

	assertSignedOut(t, here.GetJSON("/user/sessions"))
	if passwordHash(t, client, "taylor@example.test") != "" {
		t.Fatal("the password is still there")
	}
	if logged := loggedOf(t, client, "password_removed"); len(logged) != 1 {
		t.Fatalf("the log has %+v", logged)
	}
	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].Subject != "Your password was removed" {
		t.Fatalf("the user was sent %v", sent)
	}
}

func TestForcingOffAPasswordThatIsntThereRemovesNothing(t *testing.T) {
	parallel(t)

	client, _ := removing(t)
	id := createUserWithoutPassword(t, client, "taylor@example.test", false)

	removed, err := keyring.From[user](client.Context()).ForceRemovePassword(client.Context(), loadUser(t, client, id))
	if err != nil || removed {
		t.Fatalf("removed %v, %v", removed, err)
	}
	if logged := loggedOf(t, client, "password_removed"); len(logged) != 0 {
		t.Fatalf("the log has %+v", logged)
	}
}

func TestRemovingTheLastSecondFactorGoesByThePasswordAsTheLockFindsIt(t *testing.T) {
	client := managing(t, signingInByEmailToo)
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 30)
	b := withApp(t, client, app)
	// The password is taken off after the request loaded the user, as the
	// lock is held: there's none left to ask for.
	keyring.OnRemovingForTest(t.Cleanup, func(ctx context.Context) {
		if _, err := db.Table("users").Where("id", "=", id).Update(ctx, db.Values{"password": ""}); err != nil {
			t.Error(err)
		}
	})

	b.DeleteJSON("/user/authenticators/"+app, map[string]any{}).AssertOK().AssertJSONPath("status", "authenticator-removed")
}
