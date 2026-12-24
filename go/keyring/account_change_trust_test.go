package keyring_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mailtest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Account-change trust integration and non-HTTP parity tests, porting key
// cases from the PHP package's AccountChangeTrustTest.php, ImpersonationTest.php,
// AuthenticatorFreezeTest.php, and PasswordRemovalTest.php.

func TestRequireOwnerMiddlewareAllowsCountedAndExpires(t *testing.T) {
	parallel(t)

	t.Run("counted SSO link passes and expires, while uncounted passkey is refused", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, unlimited, func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.Factors.Passkeys = true
		}), webRoutes(func(route *routing.Router) {
			route.Get("/danger", ok).Middleware(auth.Authenticate{}, keyring.RequireOwner[user]{Within: 15 * time.Minute})
		}))
		client.FreezeSecond()
		p := newIdP(t, client)
		id, b := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		linkID := rowOf(t, client, id, "sso").ID
		backdate(t, client, linkID, 30)
		if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
			t.Fatal(err)
		}
		key := newPasskey(t)
		key.add(t, client, id, nil)

		// Proving only the new passkey is not enough for RequireOwner.
		withNew := browser(client, "NewKey")
		signInWithPasskey(withNew, key.assert(t, loginOptions(t, withNew))).AssertOK()
		assertConfirmRequired(t, withNew.GetJSON("/danger"))

		// Proving the counted SSO link passes, and expires after 15 minutes.
		withLink := browser(client, "Link")
		withLink.GetJSON(p.signIn(startSSO(t, withLink, ""), account{subject: "sub-1", authTime: unix(nowOf(client))})).AssertOK()
		withLink.GetJSON("/danger").AssertOK()

		client.Travel(16 * time.Minute)
		assertConfirmRequired(t, withLink.GetJSON("/danger"))
		_ = b
	})

	t.Run("provider with Never freshness satisfies RequireOwner but fresh refuses with cannot-confirm", func(t *testing.T) {
		neverClient := newApp(t, quick(ssoOn, unlimited, func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.SSO.Providers[0].Freshness = keyring.SSONever
		}), webRoutes(func(route *routing.Router) {
			route.Get("/danger", ok).Middleware(auth.Authenticate{}, keyring.RequireOwner[user]{Within: 15 * time.Minute})
		}))
		neverClient.FreezeSecond()
		p2 := newIdP(t, neverClient)
		id2, _ := linkedUser(t, neverClient, p2, "taylor@example.test", account{subject: "sub-1"})
		backdate(t, neverClient, rowOf(t, neverClient, id2, "sso").ID, 30)
		if _, err := db.Table("users").Where("id", "=", id2).Update(neverClient.Context(), db.Values{"password": nil}); err != nil {
			t.Fatal(err)
		}
		neverB := browser(neverClient, "Never")
		neverB.GetJSON(p2.signIn(startSSO(t, neverB, ""), account{subject: "sub-1", authTime: unix(nowOf(neverClient))})).AssertOK()
		neverB.GetJSON("/danger").AssertOK()
		neverB.DeleteJSON("/user/sessions", nil).AssertOK()
		neverB.PostJSON("/user/authenticators/totp", map[string]any{}).AssertForbidden().AssertExactJSON(map[string]any{
			"status":  "cannot-confirm",
			"message": "We can't confirm that it's you with the sign-in methods on your account.",
		})
	})
}

func TestChangesMiddlewareToTakeAwaySwapsFreshForOwner(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name       string
		middleware []web.Middleware
		status     int
	}{
		{"value RequireFreshVerification", []web.Middleware{keyring.RequireFreshVerification[user]{Within: 5 * time.Minute}}, 200},
		{"pointer RequireFreshVerification", []web.Middleware{&keyring.RequireFreshVerification[user]{Within: 5 * time.Minute}}, 200},
		{"level beside fresh holds for take-away too", []web.Middleware{keyring.RequireAssurance[user]{Level: keyring.AAL2}, keyring.RequireFreshVerification[user]{Within: 15 * time.Minute}}, 423},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(ssoOn, unlimited, func(cfg *keyring.Config) {
				cfg.Features.ManageAuthenticators = true
				cfg.Factors.Passkeys = true
				cfg.ChangesMiddleware = c.middleware
			}))
			client.FreezeSecond()
			p := newIdP(t, client)
			id := createUser(t, client, "taylor@example.test")
			if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
				t.Fatal(err)
			}
			linkID := insertSSOLink(t, client, id, "idp", p.issuer, "sub-1", 30)
			_ = linkID
			key := newPasskey(t)
			passkeyID := key.add(t, client, id, nil)

			b := browser(client, "Owner")
			b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", authTime: unix(nowOf(client))})).AssertOK()

			b.DeleteJSON("/user/authenticators/"+passkeyID, map[string]any{}).AssertStatus(c.status)
			b.DeleteJSON("/user/sessions", nil).AssertStatus(c.status)
		})
	}
}

func TestImpersonationRequiresCountedAAL2(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name       string
		middleware []web.Middleware
	}{
		{"default", nil},
		{"value RequireAssurance AAL2", []web.Middleware{keyring.RequireAssurance[user]{Level: keyring.AAL2}}},
		{"pointer RequireAssurance AAL2", []web.Middleware{&keyring.RequireAssurance[user]{Level: keyring.AAL2}}},
		{"zero RequireAssurance defaults to AAL2", []web.Middleware{keyring.RequireAssurance[user]{}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k := quick(ssoOn, unlimited, func(cfg *keyring.Config) {
				cfg.Features.Impersonation = true
				cfg.Features.ManageAuthenticators = true
				cfg.Factors.RecoveryCodes = 8
				if c.middleware != nil {
					cfg.Impersonation.Middleware = c.middleware
				}
			}).AllowImpersonationWhen(func(_ context.Context, impersonator, _ *user) bool {
				return impersonator.Email == "admin@example.test"
			})
			client := newApp(t, k, webRoutes(func(route *routing.Router) {
				route.Get("/billing", ok).Middleware(auth.Authenticate{}, keyring.RequireAssurance[user]{Level: keyring.AAL2})
			}))
			client.FreezeSecond()
			p := newIdP(t, client)
			adminID, _ := linkedUser(t, client, p, "admin@example.test", account{subject: "admin-1"})
			backdate(t, client, rowOf(t, client, adminID, "sso").ID, 30)
			if _, err := db.Table("users").Where("id", "=", adminID).Update(client.Context(), db.Values{"password": nil}); err != nil {
				t.Fatal(err)
			}
			// New TOTP added without password, plus new recovery codes.
			totpID := addApp(t, client, adminID, appSecret, "sha1")
			if _, err := db.Table("keyring_authenticators").Where("id", "=", totpID).Update(client.Context(), db.Values{
				"meta":       `{"algorithm":"sha1","added_without_password":true}`,
				"created_at": client.Now().UTC().Add(-24 * time.Hour).Format(time.DateTime),
			}); err != nil {
				t.Fatal(err)
			}
			targetID := createUser(t, client, "target@example.test")

			// Sign in with counted SSO (AAL1), then step up to /billing (AAL2)
			// using the new TOTP: /billing succeeds, impersonation is refused.
			b := browser(client, "Admin")
			b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "admin-1", authTime: unix(nowOf(client))})).AssertOK()
			assertConfirmRequired(t, b.GetJSON("/billing"))
			b.PostJSON("/confirm/totp", map[string]any{"code": codeFor(t, client, appSecret, 0)}).AssertOK()
			b.GetJSON("/billing").AssertOK()
			b.PostJSON("/impersonate/"+itoa(targetID), map[string]any{}).AssertForbidden().AssertJSONPath("status", "cannot-confirm")

			// Once the TOTP is established, impersonation succeeds.
			backdate(t, client, totpID, 8)
			b.PostJSON("/impersonate/"+itoa(targetID), map[string]any{}).AssertOK().AssertJSONPath("status", "impersonation-started")
		})
	}

	t.Run("asks for what counts on the confirm page, and not for what's new", func(t *testing.T) {
		k := quick(unlimited, func(cfg *keyring.Config) {
			cfg.Features.Impersonation = true
			cfg.Features.ManageAuthenticators = true
			cfg.Impersonation.Middleware = []web.Middleware{keyring.RequireAssurance[user]{Level: keyring.AAL2}}
		}).AllowImpersonationWhen(func(_ context.Context, impersonator, _ *user) bool {
			return impersonator.Email == "admin@example.test"
		})
		client := newApp(t, k)
		client.FreezeSecond()
		adminID := createUser(t, client, "admin@example.test")
		oldApp := addAppAgo(t, client, adminID, 30)
		newAppID := addApp(t, client, adminID, otherSecret, "sha1")
		if _, err := db.Table("keyring_authenticators").Where("id", "=", newAppID).Update(client.Context(), db.Values{
			"meta": `{"algorithm":"sha1","added_without_password":true}`,
		}); err != nil {
			t.Fatal(err)
		}
		targetID := createUser(t, client, "target@example.test")

		// Sign in with password + newApp -> reaches AAL2, not counted AAL2.
		b := browser(client, "Admin")
		signIn(b, "admin@example.test", password).AssertStatus(202)
		b.PostJSON("/login/challenge/totp", map[string]any{"code": codeFor(t, client, otherSecret, 0), "authenticator": newAppID}).AssertOK()

		assertConfirmRequired(t, b.PostJSON("/impersonate/"+itoa(targetID), map[string]any{}))
		b.GetJSON("/confirm").AssertOK().
			AssertJSONPath("props.authenticator.id", oldApp).
			AssertJSONPath("props.alternatives", []any{})
		// The new app is refused for this confirm.
		b.PostJSON("/confirm/totp", map[string]any{"code": codeFor(t, client, otherSecret, 1), "authenticator": newAppID}).AssertUnprocessable()
		// The established app completes it.
		b.PostJSON("/confirm/totp", map[string]any{"code": codeFor(t, client, appSecret, 0)}).AssertOK()
		b.PostJSON("/impersonate/"+itoa(targetID), map[string]any{}).AssertOK().AssertJSONPath("status", "impersonation-started")
	})

	t.Run("AAL1 middleware stays uncounted when the app chose that", func(t *testing.T) {
		k := quick(unlimited, func(cfg *keyring.Config) {
			cfg.Features.Impersonation = true
			cfg.Factors.Passkeys = true
			cfg.Impersonation.Middleware = []web.Middleware{keyring.RequireAssurance[user]{Level: keyring.AAL1}}
		}).AllowImpersonationWhen(func(_ context.Context, impersonator, _ *user) bool {
			return impersonator.Email == "admin@example.test"
		})
		client := newApp(t, k)
		client.FreezeSecond()
		adminID := createUser(t, client, "admin@example.test")
		if _, err := db.Table("users").Where("id", "=", adminID).Update(client.Context(), db.Values{"password": nil}); err != nil {
			t.Fatal(err)
		}
		addAppAgo(t, client, adminID, 30)
		key := newPasskey(t)
		key.add(t, client, adminID, nil)
		targetID := createUser(t, client, "target@example.test")

		b := browser(client, "Admin")
		signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
		b.PostJSON("/impersonate/"+itoa(targetID), map[string]any{}).AssertOK().AssertJSONPath("status", "impersonation-started")
	})
}

func TestSignInChangePruneRetentionKeepsChangedAtUntilUndoWindowEnds(t *testing.T) {
	parallel(t)

	client := managing(t)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	app := addAppAgo(t, client, id, 30)
	addAppAgo(t, client, id, 30)

	// Force-removing an established factor records changed_at = now.
	if _, err := keyring.From[user](client.Context()).ForceRemoveAuthenticator(client.Context(), loadUser(t, client, id), app); err != nil {
		t.Fatal(err)
	}
	countRows := func() int {
		n, err := db.Table("keyring_sign_in_changes").Count(client.Context())
		if err != nil {
			t.Fatal(err)
		}

		return n
	}

	client.Command("keyring:prune").AssertSuccessful()
	if countRows() != 1 {
		t.Fatalf("pruned immediately: got %d", countRows())
	}

	// At 7 days (EstablishedAfter), an email change from before changed_at
	// can still be undone (24h confirmable + 7d revertable = 8d).
	client.Travel(7 * 24 * time.Hour)
	client.Command("keyring:prune").AssertSuccessful()
	if countRows() != 1 {
		t.Fatalf("pruned at 7 days before email undo window closed: got %d", countRows())
	}

	// Past 8 days (ConfirmableFor + RevertableFor), it is pruned.
	client.Travel(24*time.Hour + time.Second)
	client.Command("keyring:prune").AssertSuccessful()
	if countRows() != 0 {
		t.Fatalf("not pruned past 8 days: got %d", countRows())
	}
}

func TestForceSetPasswordDatesAndRecordsLossOnlyWhenPreviousCounted(t *testing.T) {
	parallel(t)

	t.Run("over a counted password dates it, records changed_at, and keeps new factors uncounted", func(t *testing.T) {
		client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.Factors.Passkeys = true
		}))
		client.FreezeSecond()
		id := createUser(t, client, "taylor@example.test")
		key := newPasskey(t)
		newKeyID := key.add(t, client, id, nil)
		if _, err := db.Table("keyring_authenticators").Where("id", "=", newKeyID).Update(client.Context(), db.Values{
			"meta":       `{"user_verified":true,"added_without_password":true}`,
			"created_at": client.Now().UTC().Add(-24 * time.Hour).Format(time.DateTime),
		}); err != nil {
			t.Fatal(err)
		}
		k := keyring.From[user](client.Context())
		if err := k.ForceSetPassword(client.Context(), loadUser(t, client, id), "support chose this one"); err != nil {
			t.Fatal(err)
		}

		// Both password_set_at and changed_at are recorded.
		setAt := passwordSetAt(t, client)
		changedAt, err := db.Table("keyring_sign_in_changes").Where("authenticatable_id", "=", id).Value[*string](client.Context(), "changed_at")
		if err != nil || setAt == nil || changedAt == nil {
			t.Fatalf("setAt=%v changedAt=%v err=%v", setAt, changedAt, err)
		}

		// Signing in with the new passkey alone cannot change or end sessions.
		attacker := browser(client, "Attacker")
		signInWithPasskey(attacker, key.assert(t, loginOptions(t, attacker))).AssertOK()
		assertConfirmRequired(t, attacker.PostJSON("/user/authenticators/totp", map[string]any{}))
		assertConfirmRequired(t, attacker.DeleteJSON("/user/sessions", nil))

		// Signing in with the support-set password lets the owner remove the new passkey.
		owner := browser(client, "Owner")
		signIn(owner, "taylor@example.test", "support chose this one").AssertOK()
		owner.DeleteJSON("/user/authenticators/"+newKeyID, map[string]any{"password": "support chose this one"}).AssertOK()
	})

	t.Run("over no password records password_set_at and leaves changed_at nil", func(t *testing.T) {
		client := newApp(t, passwords(passwordAction{}))
		client.FreezeSecond()
		id := createUser(t, client, "taylor@example.test")
		if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
			t.Fatal(err)
		}

		if err := keyring.From[user](client.Context()).ForceSetPassword(client.Context(), loadUser(t, client, id), "support chose this one"); err != nil {
			t.Fatal(err)
		}
		changedAt, err := db.Table("keyring_sign_in_changes").Where("authenticatable_id", "=", id).Value[*string](client.Context(), "changed_at")
		if err != nil || changedAt != nil {
			t.Fatalf("changedAt=%v err=%v, want nil", changedAt, err)
		}
		if setAt := passwordSetAt(t, client); setAt == nil {
			t.Fatal("password_set_at was not recorded")
		}
	})
}

func TestAllowPasswordsWhenRefusesBeforeConfirmMiddleware(t *testing.T) {
	parallel(t)

	k := passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Factors.Passkeys = true
	}).AllowPasswordsWhen(func(_ context.Context, _ *user) bool { return false })
	client := newApp(t, k)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	key := newPasskey(t)
	backdate(t, client, key.add(t, client, id, nil), 30)

	// Stale session: would normally 423, but AllowPasswordsWhen answers 404 first.
	b := browser(client, "Owner")
	signInWithPasskey(b, key.assert(t, loginOptions(t, b))).AssertOK()
	client.Travel(20 * time.Minute)

	b.DeleteJSON("/user/password", map[string]any{"current_password": password}).AssertNotFound()
	b.PutJSON("/user/password", changing(password, fresh)).AssertNotFound()
}

func TestEmailChangeDeleteRequiresOwnerAndRevertPreservesBeganWith(t *testing.T) {
	parallel(t)

	t.Run("DELETE /user/email requires counted owner and allows Never SSO provider", func(t *testing.T) {
		client, _ := changingEmails(t, emailChanges(ssoOn, func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.Factors.Passkeys = true
		}))
		client.FreezeSecond()
		p := newIdP(t, client)
		id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		backdate(t, client, rowOf(t, client, id, "sso").ID, 30)
		if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
			t.Fatal(err)
		}
		key := newPasskey(t)
		key.add(t, client, id, nil)

		// Sign in with SSO, then prove the new passkey too so POST /user/email succeeds.
		b := browser(client, "Owner")
		b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", authTime: unix(nowOf(client))})).AssertOK()
		assertConfirmRequired(t, b.PostJSON("/user/email", map[string]any{"email": "new@example.test"}))
		confirmRedirect := mustParse(t, b.GetJSON("/confirm").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)["url"].(string))
		authorize := b.GetJSON(confirmRedirect.RequestURI()).AssertOK().JSON[map[string]any]()["url"].(string)
		b.GetJSON(p.signIn(authorize, account{subject: "sub-1", authTime: unix(nowOf(client))})).AssertStatus(202)
		passkeyOpts := b.GetJSON("/confirm").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)["options"].(map[string]any)
		b.PostJSON("/confirm/passkey", map[string]any{"credential": key.assert(t, passkeyOpts)}).AssertOK()
		askFor(t, b, "new@example.test")

		// Another session with only the new passkey cannot cancel it.
		attacker := browser(client, "Attacker")
		signInWithPasskey(attacker, key.assert(t, loginOptions(t, attacker))).AssertOK()
		assertConfirmRequired(t, attacker.DeleteJSON("/user/email"))

		// The session with the counted SSO link can cancel it.
		b.DeleteJSON("/user/email").AssertOK()
	})

	t.Run("undoing a change preserves what a young account began with and drops what followed", func(t *testing.T) {
		client, fake := changingEmails(t, emailChanges(ssoOn, func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.Factors.Passkeys = true
		}))
		client.FreezeSecond()
		p := newIdP(t, client)
		id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		linkID := rowOf(t, client, id, "sso").ID
		if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
			t.Fatal(err)
		}
		// Link is 2 hours old (young account), passkey added 1 hour ago.
		if _, err := db.Table("keyring_authenticators").Where("id", "=", linkID).Update(client.Context(), db.Values{
			"created_at": client.Now().UTC().Add(-2 * time.Hour).Format(time.DateTime),
		}); err != nil {
			t.Fatal(err)
		}
		beforeKey := newPasskey(t)
		before := beforeKey.add(t, client, id, nil)
		if _, err := db.Table("keyring_authenticators").Where("id", "=", before).Update(client.Context(), db.Values{
			"created_at": client.Now().UTC().Add(-time.Hour).Format(time.DateTime),
		}); err != nil {
			t.Fatal(err)
		}

		// Sign in with link, confirm with link + passkey so email change succeeds.
		b := browser(client, "Owner")
		b.GetJSON(p.signIn(startSSO(t, b, ""), account{subject: "sub-1", authTime: unix(nowOf(client))})).AssertOK()
		assertConfirmRequired(t, b.PostJSON("/user/email", map[string]any{"email": "new@example.test"}))
		confirmURL := mustParse(t, b.GetJSON("/confirm").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)["url"].(string))
		authorize := b.GetJSON(confirmURL.RequestURI()).AssertOK().JSON[map[string]any]()["url"].(string)
		b.GetJSON(p.signIn(authorize, account{subject: "sub-1", authTime: unix(nowOf(client))})).AssertStatus(202)
		confirmOpts := b.GetJSON("/confirm").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)["options"].(map[string]any)
		b.PostJSON("/confirm/passkey", map[string]any{"credential": beforeKey.assert(t, confirmOpts)}).AssertOK()
		askFor(t, b, "new@example.test")
		revert := changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/revert/")

		client.Travel(time.Minute)
		after := newPasskey(t).add(t, client, id, nil)

		pressLink(t, browser(client, "Revert"), revert).AssertOK().AssertJSONPath("status", "email-change-reverted")

		kept, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Pluck[string](client.Context(), "id")
		if err != nil {
			t.Fatal(err)
		}
		if len(kept) != 1 || kept[0] != linkID {
			t.Fatalf("kept=%v, want only %s (before=%s, after=%s removed)", kept, linkID, before, after)
		}
	})
}

func TestEmailChangeRevertRespectsMaxEstablishedAfterAndBeganWith(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name  string
		email time.Duration
		stays bool
	}{
		{"longer email setting wins", 14 * 24 * time.Hour, false},
		{"shorter email setting doesn't shorten established_after", 24 * time.Hour, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			client, fake := changingEmails(t, emailChanges(func(cfg *keyring.Config) {
				cfg.EstablishedAfter = 7 * 24 * time.Hour
				cfg.EmailChanges.EstablishedAfter = c.email
				cfg.Factors.Passkeys = true
			}))
			client.FreezeSecond()
			id := createUser(t, client, "taylor@example.test")
			here := signedInBrowser(t, client, "Owner")
			askFor(t, here, "new@example.test")
			revert := changeLinkIn(t, fake, "taylor@example.test", "Your email address is being changed", "/revert/")

			added10 := newPasskey(t).add(t, client, id, nil)
			backdate(t, client, added10, 10)
			added6 := newPasskey(t).add(t, client, id, nil)
			backdate(t, client, added6, 6)

			pressLink(t, browser(client, "Revert"), revert).AssertOK().AssertJSONPath("status", "email-change-reverted")

			kept, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Pluck[string](client.Context(), "id")
			if err != nil {
				t.Fatal(err)
			}
			has10 := false
			has6 := false
			for _, got := range kept {
				if got == added10 {
					has10 = true
				}
				if got == added6 {
					has6 = true
				}
			}
			if has10 != c.stays || has6 {
				t.Errorf("kept=%v (has10=%v want %v, has6=%v want false)", kept, has10, c.stays, has6)
			}
		})
	}
}

func TestRecoveryCodeOfReplacedSetCountsForFifteenMinutes(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name    string
		minutes int
		times   int
		status  int
	}{
		{"before making any", 0, 0, 200},
		{"at once", 0, 1, 200},
		{"after replacing twice", 1, 2, 200},
		{"at fifteen minutes", 15, 1, 200},
		{"after fifteen minutes", 16, 1, 423},
	} {
		t.Run(c.name, func(t *testing.T) {
			client := newApp(t, quick(unlimited, func(cfg *keyring.Config) {
				cfg.Features.ManageAuthenticators = true
				cfg.Factors.RecoveryCodes = 8
				cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
			}), webRoutes(func(route *routing.Router) {
				route.Get("/end-it", ok).Middleware(auth.Authenticate{}, keyring.RequireOwner[user]{Within: time.Hour})
			}))
			fake := mailtest.New(client)
			client.FreezeSecond()
			id := createUser(t, client, "taylor@example.test")
			if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
				t.Fatal(err)
			}
			phone := addAppAgo(t, client, id, 30)
			codes, setID := addRecoveryCodes(t, client, id)
			backdate(t, client, setID, 30)

			// Sign in with emailed code + established recovery code.
			b := browser(client, "LostPhone")
			askForCode(b, "taylor@example.test").AssertOK()
			typeCode(b, latestCode(t, fake, "taylor@example.test")).AssertStatus(202)
			b.PostJSON("/login/challenge/recovery", map[string]any{"code": codes[0]}).AssertOK()

			for range c.times {
				b.PostJSON("/user/authenticators/recovery", map[string]any{}).AssertOK()
				b.PostJSON("/user/authenticators/recovery/confirm", map[string]any{}).AssertOK()
			}

			client.Travel(time.Duration(c.minutes) * time.Minute)
			b.DeleteJSON("/user/authenticators/"+phone, map[string]any{}).AssertStatus(c.status)

			// Never counts longer than 15 minutes even for a 1-hour RequireOwner route.
			if c.minutes == 16 && c.times > 0 {
				assertConfirmRequired(t, b.GetJSON("/end-it"))
			}
		})
	}
}

func TestPasswordResetRemovesNewFactorsAndChecksLengthAlone(t *testing.T) {
	parallel(t)

	t.Run("removes new passkey and recovery codes and dispatches AuthenticatorRemoved", func(t *testing.T) {
		client := newApp(t, passwords(passwordAction{}, ssoOn, func(cfg *keyring.Config) {
			cfg.Features.ManageAuthenticators = true
			cfg.Factors.Passkeys = true
			cfg.Factors.RecoveryCodes = 8
		}))
		client.FreezeSecond()
		events := eventtest.New(client, eventtest.Only(keyring.AuthenticatorRemoved[user]{}))
		p := newIdP(t, client)
		id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		backdate(t, client, rowOf(t, client, id, "sso").ID, 30)
		newPasskey(t).add(t, client, id, nil)
		addRecoveryCodes(t, client, id)

		storeResetLink(t, client, "taylor@example.test", resetToken, 0)
		// Short password refused because no established second factor stays.
		browser(client, "Reset").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "tenchars12")).
			AssertUnprocessable().AssertJSONPath("errors.password.0", "The password field must be at least 15 characters.")
		// Password and authenticators untouched.
		if !matchesStored(t, client, password) {
			t.Fatal("password changed on refused short reset")
		}
		if n, _ := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Count(client.Context()); n != 3 {
			t.Fatalf("authenticators removed on refused short reset: left=%d", n)
		}

		// Long password succeeds and removes SSO + new passkey + new recovery codes.
		browser(client, "Reset").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()
		if n, _ := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Count(client.Context()); n != 0 {
			t.Fatalf("expected 0 authenticators after reset, got %d", n)
		}
		events.AssertDispatchedTimes[keyring.AuthenticatorRemoved[user]](3)
	})

	t.Run("keeps nothing removed for being new when EstablishedAfter is 0", func(t *testing.T) {
		client := newApp(t, passwords(passwordAction{}, ssoOn, func(cfg *keyring.Config) {
			cfg.EstablishedAfter = 0
			cfg.Features.ManageAuthenticators = true
			cfg.Factors.Passkeys = true
		}))
		client.FreezeSecond()
		p := newIdP(t, client)
		id, _ := linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})
		newKeyID := newPasskey(t).add(t, client, id, nil)

		storeResetLink(t, client, "taylor@example.test", resetToken, 0)
		browser(client, "Reset").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, "tenchars12")).AssertOK()

		left, err := db.Table("keyring_authenticators").Where("authenticatable_id", "=", id).Pluck[string](client.Context(), "id")
		if err != nil {
			t.Fatal(err)
		}
		if len(left) != 1 || left[0] != newKeyID {
			t.Fatalf("left=%v, want only %s", left, newKeyID)
		}
	})
}

func TestForceSetPasswordValidatesEmptyUnchangedHeldAndTakesCurrentPassword(t *testing.T) {
	parallel(t)

	k := passwords(passwordAction{}, func(cfg *keyring.Config) {
		cfg.Factors.Passkeys = true
	})
	client := newApp(t, k)
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	u := loadUser(t, client, id)

	if takes, err := k.TakesCurrentPassword(client.Context(), u); err != nil || !takes {
		t.Fatalf("TakesCurrentPassword(established) = %v, %v, want true, nil", takes, err)
	}
	if err := k.ForceSetPassword(client.Context(), u, ""); err == nil {
		t.Fatal("expected ForceSetPassword with empty password to fail")
	}
	if err := k.ForceSetPassword(client.Context(), u, password); err == nil {
		t.Fatal("expected ForceSetPassword with unchanged password to fail")
	}
	if _, err := k.RequirePasswordChange(client.Context(), u, "breached"); err != nil {
		t.Fatal(err)
	}
	if err := k.ForceSetPassword(client.Context(), u, fresh); err != nil {
		t.Fatalf("ForceSetPassword(fresh): %v", err)
	}
	u = loadUser(t, client, id)
	if err := k.ForceSetPassword(client.Context(), u, password); err == nil {
		t.Fatal("expected ForceSetPassword back to held password to fail")
	}

	// Beside an established passkey, the support-set password is uncounted so
	// TakesCurrentPassword is false until established_after passes.
	backdate(t, client, newPasskey(t).add(t, client, id, nil), 30)
	if takes, err := k.TakesCurrentPassword(client.Context(), u); err != nil || takes {
		t.Fatalf("TakesCurrentPassword(new beside old passkey) = %v, %v, want false, nil", takes, err)
	}
}

func insertSSOLink(t testing.TB, client *laraveltest.Client, userID int64, provider, issuer, subject string, daysAgo int) string {
	t.Helper()

	sum := sha256.Sum256([]byte(issuer + "\x00" + subject))
	credID := "sso:" + hex.EncodeToString(sum[:])
	metaBytes, err := json.Marshal(map[string]any{"provider": provider, "issuer": issuer, "subject": subject})
	if err != nil {
		t.Fatal(err)
	}
	at := client.Now().UTC().Add(-time.Duration(daysAgo) * 24 * time.Hour).Format(time.DateTime)
	id := "01jtestssolink000000000001"
	if err := db.Table("keyring_authenticators").Insert(client.Context(), db.Values{
		"id":                   id,
		"authenticatable_type": `App\Models\User`,
		"authenticatable_id":   userID,
		"factor":               "sso",
		"name":                 "IdP",
		"credential_id":        credID,
		"meta":                 string(metaBytes),
		"confirmed_at":         at,
		"created_at":           at,
		"updated_at":           at,
	}); err != nil {
		t.Fatal(err)
	}

	return id
}

func TestPasswordFromSupportCountsWithTheUserLoadedOnce(t *testing.T) {
	parallel(t)

	client := newApp(t, passwords(passwordAction{}, func(cfg *keyring.Config) {
		unlimited(cfg)
		cfg.Features.ManageAuthenticators = true
		cfg.Factors.Passkeys = true
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"password": nil}); err != nil {
		t.Fatal(err)
	}
	passkey := newPasskey(t).add(t, client, id, nil)
	backdate(t, client, passkey, 30)
	addAppAgo(t, client, id, 30)
	newer := newPasskey(t).add(t, client, id, nil)
	if _, err := db.Table("keyring_authenticators").Where("id", "=", newer).Update(client.Context(), db.Values{
		"meta":       `{"user_verified":true,"added_without_password":true}`,
		"created_at": client.Now().UTC().Add(-24 * time.Hour).Format(time.DateTime),
	}); err != nil {
		t.Fatal(err)
	}

	// A support tool may load the user once, and make each call with that
	// value, which has no password.
	ctx, k, u := client.Context(), keyring.From[user](client.Context()), loadUser(t, client, id)
	if _, err := k.ForceRemoveAuthenticator(ctx, u, passkey); err != nil {
		t.Fatal(err)
	}
	if err := k.ForceSetPassword(ctx, u, "support chose this one"); err != nil {
		t.Fatal(err)
	}
	client.Travel(time.Second)
	if _, err := k.ForceRemoveAuthenticators(client.Context(), u, "totp"); err != nil {
		t.Fatal(err)
	}

	b := browser(client, "Owner")
	signIn(b, "taylor@example.test", "support chose this one").AssertOK()
	b.DeleteJSON("/user/authenticators/"+newer, map[string]any{"password": "support chose this one"}).AssertOK()
}

func TestConfirmIsNotBuiltOnARecoveryCodeItDoesNotTake(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		unlimited(cfg)
		cfg.Factors.RecoveryCodes = 8
	}), webRoutes(func(route *routing.Router) {
		route.Get("/aal1", ok).Middleware(auth.Authenticate{}, keyring.RequireAssurance[user]{Level: keyring.AAL1})
		route.Post("/drop", func(r *web.Request) *web.Response {
			r.Session().Forget("keyring.verified.password")

			return web.NoContent()
		})
	}))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	addAppAgo(t, client, id, 30)
	codes, set := addRecoveryCodes(t, client, id)
	backdate(t, client, set, 30)

	b := browser(client, "Owner")
	signIn(b, "taylor@example.test", password).AssertStatus(202)
	b.PostJSON("/login/challenge/recovery", map[string]any{"code": codes[0]}).AssertOK()
	b.PostJSON("/drop", nil).AssertNoContent()

	assertConfirmRequired(t, b.GetJSON("/aal1"))
	b.PostJSON("/confirm/password", map[string]any{"password": password}).AssertOK()
	b.GetJSON("/aal1").AssertOK()
}
