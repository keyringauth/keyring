package keyring_test

import (
	"net/url"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Users held until they choose a new password, and where they carry on to
// once they have.

// taylor loads taylor@example.test.
func taylor(t testing.TB, client *laraveltest.Client) *user {
	t.Helper()

	found, err := auth.ModelUsers[user]{}.FindForLogin(client.Context(), "taylor@example.test")
	if err != nil || found == nil {
		t.Fatalf("taylor@example.test isn't there: %v", err)
	}

	return found
}

// hold holds taylor@example.test until they choose a new password.
func hold(t testing.TB, client *laraveltest.Client, reason string) bool {
	t.Helper()

	held, err := keyring.From[user](client.Context()).RequirePasswordChange(client.Context(), taylor(t, client), reason)
	if err != nil {
		t.Fatal(err)
	}

	return held
}

// holding is Keyring with password changes on and a page to change it on,
// and pages of the application's own.
func holding(t testing.TB, configure ...func(cfg *keyring.Config)) *laraveltest.Client {
	t.Helper()

	k := passwords(passwordAction{}, append([]func(cfg *keyring.Config){func(cfg *keyring.Config) {
		cfg.PasswordChangeURL = "/settings/password"
	}}, configure...)...)

	return newApp(t, k, webRoutes(func(route *routing.Router) {
		route.Get("/billing", ok).Name("billing")
		route.Post("/billing", ok)
		route.Get("/settings/password", ok)
		route.Post("/settings/password", ok)
		route.Get("/help", ok).Name("help.index")
	}))
}

// navigating is the browser asking for a page as a browser does when it
// navigates to one.
func navigating(b *laraveltest.Client) *laraveltest.Client {
	return b.WithHeader("Accept", "text/html").
		WithHeader("Sec-Fetch-Mode", "navigate").
		WithHeader("Sec-Fetch-Dest", "document").
		WithoutRedirects()
}

func TestAHoldIsKeptWithItsReasonAndCancelled(t *testing.T) {
	parallel(t)

	client := holding(t)
	createUser(t, client, "taylor@example.test")
	k := keyring.From[user](client.Context())
	events := eventtest.New(client, eventtest.Only(keyring.PasswordChangeRequired[user]{}))

	if !hold(t, client, "Found in a breach") || !hold(t, client, "Seen again") {
		t.Fatal("the user wasn't held")
	}
	// One hold, however often the evidence turns up.
	events.AssertDispatchedTimes[keyring.PasswordChangeRequired[user]](1)
	if count, _ := db.Table("keyring_password_holds").Count(client.Context()); count != 1 {
		t.Errorf("there are %d holds", count)
	}
	held, err := k.RequiresPasswordChange(client.Context(), taylor(t, client))
	if err != nil || !held {
		t.Errorf("RequiresPasswordChange is %v, %v", held, err)
	}
	if reason, _ := k.PasswordChangeReason(client.Context(), taylor(t, client)); reason != "Found in a breach" {
		t.Errorf("the reason is %q", reason)
	}
	// Kept as the PHP package keeps it: the hash it was placed over.
	type row struct {
		Type     string  `db:"authenticatable_type"`
		Password *string `db:"password"`
		LiftedAt *string `db:"lifted_at"`
	}
	stored, err := db.SelectOne[row](client.Context(), "select authenticatable_type, password, cast(lifted_at as "+textCast(client.Context())+") as lifted_at from keyring_password_holds")
	if err != nil {
		t.Fatal(err)
	}
	if stored.Type != `App\Models\User` || stored.Password == nil || *stored.Password != passwordHash(t, client, "taylor@example.test") || stored.LiftedAt != nil {
		t.Errorf("the hold is kept as %+v", stored)
	}

	if err := k.CancelPasswordChange(client.Context(), taylor(t, client)); err != nil {
		t.Fatal(err)
	}
	if held, _ := k.RequiresPasswordChange(client.Context(), taylor(t, client)); held {
		t.Error("a cancelled hold still holds")
	}
	if reason, _ := k.PasswordChangeReason(client.Context(), taylor(t, client)); reason != "" {
		t.Errorf("a cancelled hold has the reason %q", reason)
	}

	// Holding them again says so again, with no reason kept as none.
	hold(t, client, "")
	events.AssertDispatchedTimes[keyring.PasswordChangeRequired[user]](2)
	reason, err := db.Table("keyring_password_holds").Value[*string](client.Context(), "reason")
	if err != nil || reason != nil {
		t.Errorf("the reason is kept as %v, %v", reason, err)
	}
}

func TestAUserWithoutAPasswordIsNeverHeld(t *testing.T) {
	parallel(t)

	client := holding(t)
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}

	if hold(t, client, "") {
		t.Error("a user without a password was held")
	}
	if held, _ := keyring.From[user](client.Context()).RequiresPasswordChange(client.Context(), taylor(t, client)); held {
		t.Error("a user without a password is held")
	}
}

func TestAHeldUserIsKeptToChangingTheirPassword(t *testing.T) {
	parallel(t)

	client := holding(t, func(cfg *keyring.Config) { cfg.PasswordChangeExcept = []string{"help.*", ""} })
	createUser(t, client, "taylor@example.test")
	hold(t, client, "Found in a breach")
	b := signedInBrowser(t, client, "Browser 1")

	b.GetJSON("/user/sessions").AssertForbidden().AssertExactJSON(map[string]any{
		"status":   "change-password",
		"message":  "Choose a new password to carry on.",
		"redirect": "/settings/password",
	})
	navigating(b).Get("/billing").AssertRedirect(site("/settings/password"))

	// What they still need.
	b.GetJSON("/settings/password").AssertOK()
	b.GetJSON("/help").AssertOK()
	b.GetJSON("/confirm").AssertOK()

	b.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertJSONPath("status", "password-updated")
	b.GetJSON("/user/sessions").AssertOK()
	b.GetJSON("/billing").AssertOK()

	// Signing out is let through too.
	hold(t, client, "")
	b.PostJSON("/logout", nil).AssertNoContent()
}

func TestAHeldBrowserWithNowhereToGoIsAnswered403(t *testing.T) {
	parallel(t)

	client := holding(t, func(cfg *keyring.Config) { cfg.PasswordChangeURL = "" })
	createUser(t, client, "taylor@example.test")
	hold(t, client, "")
	b := signedInBrowser(t, client, "Browser 1")

	b.GetJSON("/billing").AssertForbidden().AssertJSONPath("redirect", nil)
	navigating(b).Get("/billing").AssertForbidden()
	browser(client, "Guest").GetJSON("/billing").AssertOK()
}

func TestASessionTrustsThatThereWasNoHoldForAMinute(t *testing.T) {
	parallel(t)

	client := holding(t)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/billing").AssertOK()

	hold(t, client, "")
	client.Travel(59 * time.Second)
	b.GetJSON("/billing").AssertOK()
	client.Travel(2 * time.Second)
	b.GetJSON("/billing").AssertForbidden()
}

func TestAChangeLiftsTheHoldAndThePasswordItWasPlacedOverCantComeBack(t *testing.T) {
	parallel(t)

	client := holding(t)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	before := passwordHash(t, client, "taylor@example.test")
	hold(t, client, "Found in a breach")
	b := signedInBrowser(t, client, "Browser 1")

	b.PutJSON("/user/password", changing(password, fresh)).AssertOK()

	type row struct {
		Password *string `db:"password"`
		LiftedAt *string `db:"lifted_at"`
	}
	lifted, err := db.SelectOne[row](client.Context(), "select password, cast(lifted_at as "+textCast(client.Context())+") as lifted_at from keyring_password_holds")
	if err != nil {
		t.Fatal(err)
	}
	if lifted.LiftedAt == nil || lifted.Password == nil || *lifted.Password != before {
		t.Errorf("the hold is %+v, want it lifted, keeping the password it was placed over", lifted)
	}

	b.PutJSON("/user/password", changing(fresh, password)).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{"You can't go back to that password. Choose another."})

	// Even after another password, for a year.
	b.PutJSON("/user/password", changing(fresh, "another long passphrase here")).AssertOK()
	b.PutJSON("/user/password", changing("another long passphrase here", password)).AssertUnprocessable()
	client.Travel(366 * 24 * time.Hour)
	b = signedInBrowserWith(t, client, "Browser 2", "another long passphrase here")
	b.PutJSON("/user/password", changing("another long passphrase here", password)).AssertOK()
}

// signedInBrowserWith is a browser signed in as taylor@example.test with
// the password.
func signedInBrowserWith(t testing.TB, client *laraveltest.Client, agent, chosen string) *laraveltest.Client {
	t.Helper()

	b := browser(client, agent)
	signIn(b, "taylor@example.test", chosen).AssertOK()

	return b
}

func TestAResetBackToTheHeldPasswordPutsTheHoldBack(t *testing.T) {
	parallel(t)

	client := holding(t)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	hold(t, client, "Found in a breach")
	b := signedInBrowser(t, client, "Browser 1")
	b.PutJSON("/user/password", changing(password, fresh)).AssertOK()
	events := eventtest.New(client, eventtest.Only(keyring.PasswordChangeRequired[user]{}))

	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, password)).AssertOK()

	events.AssertDispatchedTimes[keyring.PasswordChangeRequired[user]](1)
	if held, _ := keyring.From[user](client.Context()).RequiresPasswordChange(client.Context(), taylor(t, client)); !held {
		t.Error("a reset to the held password let the user go")
	}
	signedInBrowser(t, client, "Browser 3").GetJSON("/user/sessions").AssertForbidden()

	// A reset to another lets them go.
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 4").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh+" again")).AssertOK()
	signedInBrowserWith(t, client, "Browser 5", fresh+" again").GetJSON("/user/sessions").AssertOK()
}

// A removal lifts the hold and keeps the held password, so a reset back to
// it, or a new one set to it, still finds it, though the account had no
// password to be the same as.
func TestAResetBackToTheHeldPasswordAfterARemovalPutsTheHoldBack(t *testing.T) {
	parallel(t)

	for name, remove := range map[string]func(t *testing.T, client *laraveltest.Client){
		// A held user can't remove it (the hold refuses DELETE
		// /user/password), so they change it first, which lifts the hold.
		"the user's own, after a change": func(t *testing.T, client *laraveltest.Client) {
			b := signedInBrowser(t, client, "Browser 1")
			b.PutJSON("/user/password", changing(password, fresh)).AssertOK()
			b.DeleteJSON("/user/password", removal(fresh)).AssertOK()
		},
		"forced": func(t *testing.T, client *laraveltest.Client) {
			if removed, err := keyring.From[user](client.Context()).ForceRemovePassword(client.Context(), taylor(t, client)); err != nil || !removed {
				t.Fatalf("removed %v, %v", removed, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := holding(t, signingInByEmailToo)
			client.FreezeSecond()
			createUser(t, client, "taylor@example.test")
			hold(t, client, "Found in a breach")
			remove(t, client)
			if passwordHash(t, client, "taylor@example.test") != "" {
				t.Fatal("the password is still there")
			}
			if held, _ := keyring.From[user](client.Context()).RequiresPasswordChange(client.Context(), taylor(t, client)); held {
				t.Fatal("the removal didn't lift the hold")
			}
			events := eventtest.New(client, eventtest.Only(keyring.PasswordChangeRequired[user]{}))

			storeResetLink(t, client, "taylor@example.test", resetToken, 0)
			browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, password)).AssertOK()

			events.AssertDispatchedTimes[keyring.PasswordChangeRequired[user]](1)
			if held, _ := keyring.From[user](client.Context()).RequiresPasswordChange(client.Context(), taylor(t, client)); !held {
				t.Error("a reset to the held password after a removal let the user go")
			}
			signedInBrowser(t, client, "Browser 3").GetJSON("/user/sessions").AssertForbidden()
		})
	}
}

func TestAResetToAnotherPasswordAfterARemovalLeavesTheHoldLifted(t *testing.T) {
	parallel(t)

	client := holding(t, signingInByEmailToo)
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	hold(t, client, "Found in a breach")
	if removed, err := keyring.From[user](client.Context()).ForceRemovePassword(client.Context(), taylor(t, client)); err != nil || !removed {
		t.Fatalf("removed %v, %v", removed, err)
	}
	events := eventtest.New(client, eventtest.Only(keyring.PasswordChangeRequired[user]{}))

	storeResetLink(t, client, "taylor@example.test", resetToken, 0)
	browser(client, "Browser 2").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()

	events.AssertDispatchedTimes[keyring.PasswordChangeRequired[user]](0)
	signedInBrowserWith(t, client, "Browser 3", fresh).GetJSON("/user/sessions").AssertOK()
}

func TestSettingTheHeldPasswordAfterARemovalIsRefused(t *testing.T) {
	parallel(t)

	client := holding(t, signingInByEmailToo)
	id := createUser(t, client, "taylor@example.test")
	addAppAgo(t, client, id, 8)
	hold(t, client, "Found in a breach")
	b := browser(client, "Browser 1")
	signIn(b, "taylor@example.test", password).AssertStatus(202)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": codeFor(t, client, appSecret, 0)}).AssertOK()
	b.PutJSON("/user/password", changing(password, fresh)).AssertOK()
	b.DeleteJSON("/user/password", removal(fresh)).AssertOK()

	b.PutJSON("/user/password", map[string]any{"password": password, "password_confirmation": password}).
		AssertUnprocessable().
		AssertJSONPath("errors.password", []any{"You can't go back to that password. Choose another."})
	if passwordHash(t, client, "taylor@example.test") != "" {
		t.Fatal("the held password was set")
	}
}

func TestTheChangeCarriesAHeldUserOnToThePageTheHoldStoppedThemOn(t *testing.T) {
	parallel(t)

	client := holding(t)
	createUser(t, client, "taylor@example.test")
	hold(t, client, "")
	b := signedInBrowser(t, client, "Browser 1")

	navigating(b).Get("/billing?tab=invoices").AssertRedirect(site("/settings/password"))
	// Kept through a refused change.
	b.PutJSON("/user/password", changing(wrong, fresh)).AssertUnprocessable()

	b.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertExactJSON(map[string]any{
		"status":   "password-updated",
		"message":  "Your password has been changed.",
		"redirect": site("/billing?tab=invoices"),
	})
}

func TestAPageVisitsChangeIsSentOnToIt(t *testing.T) {
	parallel(t)

	client := holding(t)
	createUser(t, client, "taylor@example.test")
	hold(t, client, "")
	b := signedInBrowser(t, client, "Browser 1")
	navigating(b).Get("/billing").AssertRedirect(site("/settings/password"))

	b.WithHeader("Accept", "text/html").WithoutRedirects().Put("/user/password", url.Values{
		"current_password": {password}, "password": {fresh}, "password_confirmation": {fresh},
	}).AssertRedirect(site("/billing"))
}

func TestOnlyANavigationToAPageOfTheApplicationsOwnIsCarriedOnTo(t *testing.T) {
	parallel(t)

	for name, visit := range map[string]func(b *laraveltest.Client){
		"a fetch()":      func(b *laraveltest.Client) { b.GetJSON("/billing") },
		"no Sec-Fetch-*": func(b *laraveltest.Client) { b.WithHeader("Accept", "text/html").WithoutRedirects().Get("/billing") },
		"a prefetch": func(b *laraveltest.Client) {
			navigating(b).WithHeader("Sec-Purpose", "prefetch;prerender").Get("/billing")
		},
		"an image":              func(b *laraveltest.Client) { navigating(b).WithHeader("Sec-Fetch-Dest", "image").Get("/billing") },
		"Keyring's own page":    func(b *laraveltest.Client) { navigating(b).Get("/user/sessions") },
		"the page it's sent to": func(b *laraveltest.Client) { navigating(b).Get("/settings/%70assword") },
		"an Inertia prefetch": func(b *laraveltest.Client) {
			navigating(b).WithHeader("X-Inertia", "true").WithHeader("Purpose", "prefetch").Get("/billing")
		},
		"an Inertia partial reload": func(b *laraveltest.Client) {
			navigating(b).WithHeader("X-Inertia", "true").WithHeader("X-Inertia-Partial-Data", "invoices").Get("/billing")
		},
	} {
		t.Run(name, func(t *testing.T) {
			client := holding(t)
			createUser(t, client, "taylor@example.test")
			hold(t, client, "")
			b := signedInBrowser(t, client, "Browser 1")

			visit(b)

			b.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertJSONMissingPath("redirect")
		})
	}
}

func TestAnInertiaVisitIsCarriedOnTo(t *testing.T) {
	parallel(t)

	client := holding(t)
	createUser(t, client, "taylor@example.test")
	hold(t, client, "")
	b := signedInBrowser(t, client, "Browser 1")

	b.WithHeader("Accept", "text/html").WithHeader("X-Inertia", "true").WithoutRedirects().Get("/billing")

	b.PutJSON("/user/password", changing(password, fresh)).AssertJSONPath("redirect", site("/billing"))
}

// Carried on to one of Keyring's pages, the answer names it, as the PHP
// package's StatusResponse does for a frontend whose pages aren't at
// Keyring's URLs.
// Keyring saves none of its own pages, but the PHP package sharing the
// session might have saved one.
func TestCarryingOnToKeyringsPageNamesIt(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.PasswordChangeURL = "/settings/password"
	}), webRoutes(func(route *routing.Router) {
		route.Post("/save-login", func(r *web.Request) *web.Response {
			keyring.SaveDetourForTest(r, auth.User[user](r), site("/login"))

			return web.NoContent()
		})
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.PostJSON("/save-login", map[string]any{}).AssertNoContent()
	hold(t, client, "")

	b.PutJSON("/user/password", changing(password, fresh)).AssertOK().
		AssertJSONPath("page", "login").
		AssertJSONPath("redirect", site("/login"))
}

func TestAPageSavedIsntCarriedOnToAfterAnHourOrForAnotherAccountOrUnheld(t *testing.T) {
	parallel(t)

	t.Run("an hour on", func(t *testing.T) {
		client := holding(t)
		client.FreezeSecond()
		createUser(t, client, "taylor@example.test")
		hold(t, client, "")
		b := signedInBrowser(t, client, "Browser 1")
		navigating(b).Get("/billing")

		client.Travel(61 * time.Minute)
		b.GetJSON("/confirm").AssertOK()
		b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
		b.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertJSONMissingPath("redirect")
	})

	t.Run("another account", func(t *testing.T) {
		client := holding(t)
		createUser(t, client, "taylor@example.test")
		createUser(t, client, "other@example.test")
		hold(t, client, "")
		b := signedInBrowser(t, client, "Browser 1")
		navigating(b).Get("/billing")
		b.PostJSON("/logout", nil).AssertNoContent()

		signIn(b, "other@example.test", password).AssertOK()
		if _, err := keyring.From[user](client.Context()).RequirePasswordChange(client.Context(), func() *user {
			found, _ := auth.ModelUsers[user]{}.FindForLogin(client.Context(), "other@example.test")
			return found
		}(), ""); err != nil {
			t.Fatal(err)
		}
		b.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertJSONMissingPath("redirect")
	})

	t.Run("a change the user chose", func(t *testing.T) {
		client := holding(t)
		createUser(t, client, "taylor@example.test")
		hold(t, client, "")
		b := signedInBrowser(t, client, "Browser 1")
		navigating(b).Get("/billing")
		if err := keyring.From[user](client.Context()).CancelPasswordChange(client.Context(), taylor(t, client)); err != nil {
			t.Fatal(err)
		}

		b.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertJSONMissingPath("redirect")
	})
}

func TestASignInForgetsWhereTheBrowserWasGoing(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.PasswordChangeURL = "/settings/password"
		cfg.PasswordChangeExcept = []string{"test.*"}
	}), webRoutes(func(route *routing.Router) {
		route.Get("/billing", ok)
		route.Post("/test/sign-in-again", func(r *web.Request) *web.Response {
			if err := keyring.SignInForTest(r, auth.User[user](r)); err != nil {
				return web.Fail(err)
			}

			return web.NoContent()
		}).Name("test.sign-in-again")
	}))
	createUser(t, client, "taylor@example.test")
	hold(t, client, "")
	b := signedInBrowser(t, client, "Browser 1")
	navigating(b).Get("/billing").AssertRedirect(site("/settings/password"))

	b.PostJSON("/test/sign-in-again", nil).AssertNoContent()

	b.PutJSON("/user/password", changing(password, fresh)).AssertOK().AssertJSONMissingPath("redirect")
}

// A hold that can't be read isn't taken for none: the change fails before
// the action saves anything, rather than lifting a hold it never looked
// at, and the reason is an error rather than "".
func TestAHoldThatCantBeReadFailsTheChangeAndTheReason(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.PasswordChangeURL = "/settings/password"
	}), withDDL)
	createUser(t, client, "taylor@example.test")
	hold(t, client, "Found in a breach")
	b := signedInBrowser(t, client, "Browser 1")
	k := keyring.From[user](client.Context())
	for _, column := range []string{"password", "reason"} {
		if _, err := db.Exec(client.Context(), "alter table keyring_password_holds rename column "+column+" to unreadable_"+column); err != nil {
			t.Fatal(err)
		}
	}

	b.PutJSON("/user/password", changing(password, fresh)).AssertStatus(500)

	if matchesStored(t, client, fresh) {
		t.Error("the change was saved")
	}
	if held, err := k.RequiresPasswordChange(client.Context(), taylor(t, client)); err != nil || !held {
		t.Errorf("RequiresPasswordChange is %v, %v, want the hold still in force", held, err)
	}
	if reason, err := k.PasswordChangeReason(client.Context(), taylor(t, client)); err == nil {
		t.Errorf("the reason is %q with no error", reason)
	}
}

func TestAHeldUserCanStillVerifyTheirAddressAndPostToTheChangePage(t *testing.T) {
	parallel(t)

	client := holding(t, func(cfg *keyring.Config) { cfg.Features.EmailVerification = true })
	createUser(t, client, "taylor@example.test")
	hold(t, client, "")
	b := signedInBrowser(t, client, "Browser 1")
	b.GetJSON("/user/sessions").AssertForbidden()

	b.GetJSON("/email/verify").AssertOK().AssertJSONPath("status", "email-verified")
	b.PostJSON("/settings/password", nil).AssertOK()
	b.PostJSON("/billing", nil).AssertForbidden()
}
