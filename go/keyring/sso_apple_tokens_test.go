package keyring_test

import (
	"context"
	"errors"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/queuetest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
	"keyringauth.com/go/keyringtest"
)

// Revoking Apple's refresh token when its link goes, and Apple's
// server-to-server notifications, as the PHP package's TokenRevocationTest
// and ProviderNotificationsTest.

// secretOf is the link's secret as it's stored, and as it reads.
func secretOf(t testing.TB, client *laraveltest.Client, link string) (stored, plain string) {
	t.Helper()

	secrets, err := db.Table("keyring_authenticators").Where("id", "=", link).Pluck[*string](client.Context(), "secret")
	if err != nil || len(secrets) != 1 {
		t.Fatalf("%v %v", secrets, err)
	}
	if secrets[0] == nil {
		return "", ""
	}
	plain, err = crypt.DecryptString(client.Context(), *secrets[0])
	if err != nil {
		t.Fatal(err)
	}

	return *secrets[0], plain
}

func TestAppleRefreshTokensAreKeptAndRevoked(t *testing.T) {
	t.Run("kept on the link at a sign in, encrypted and never shown, the newest of them", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		link := appleLink(t, client, createUser(t, client, "taylor@example.test"))
		b := browser(client, "Apple")

		signInAtApple(t, client, apple, b).AssertOK()
		stored, plain := secretOf(t, client, link)
		if tokens := apple.RefreshTokens(); len(tokens) != 1 || plain != tokens[0] || strings.Contains(stored, tokens[0]) {
			t.Errorf("stored %q, plain %q, tokens %v", stored, plain, tokens)
		}
		for _, row := range events(t, client) {
			if row.Meta != nil && strings.Contains(*row.Meta, plain) {
				t.Errorf("logged %v", *row.Meta)
			}
		}

		b.PostJSON("/logout", nil)
		signInAtApple(t, client, apple, b).AssertOK()
		if _, plain := secretOf(t, client, link); plain != apple.RefreshTokens()[1] {
			t.Errorf("kept %q", plain)
		}
	})
	t.Run("kept on a new link", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		createUser(t, client, "taylor@example.test")
		b := browser(client, "Apple")
		signIn(b, "taylor@example.test", password).AssertOK()
		begun := b.PostJSON("/user/authenticators/sso", map[string]any{"provider": "apple", "password": password}).AssertOK()
		authorize := begun.JSON[map[string]any]()["enrollment"].(map[string]any)["url"].(string)
		cookie := bindingOf(t, begun)

		resumeAt(t, b, held(t, postFromApple(t, client, apple.Approve(authorize), cookie)), cookie).AssertOK().AssertJSONPath("status", "authenticator-added")
		rows := ssoRows(t, client)
		if _, plain := secretOf(t, client, rows[0].ID); len(rows) != 1 || plain != apple.RefreshTokens()[0] {
			t.Errorf("rows %v, plain %q", rows, plain)
		}
	})
	t.Run("not kept for a provider that can't revoke", func(t *testing.T) {
		client := newApp(t, quick(ssoOn, unlimited))
		p := newIdP(t, client)
		linkedUser(t, client, p, "taylor@example.test", account{subject: "sub-1"})

		if stored, _ := secretOf(t, client, ssoRows(t, client)[0].ID); stored != "" {
			t.Errorf("stored %q", stored)
		}
	})
	t.Run("revoked when the user unlinks Apple, or their links are deleted with the account", func(t *testing.T) {
		for _, remove := range []func(t *testing.T, client *laraveltest.Client, b *laraveltest.Client, id int64, link string){
			func(t *testing.T, _ *laraveltest.Client, b *laraveltest.Client, _ int64, link string) {
				b.DeleteJSON("/user/authenticators/"+link, map[string]any{}).AssertOK()
			},
			func(t *testing.T, client *laraveltest.Client, _ *laraveltest.Client, id int64, _ string) {
				if err := keyring.From[user](client.Context()).RevokeLinks(client.Context(), loadUser(t, client, id)); err != nil {
					t.Fatal(err)
				}
			},
		} {
			// Each in an application of its own, which ends its database
			// transaction before the next begins.
			t.Run("", func(t *testing.T) {
				client, apple, _ := appleApp(t)
				id := createUser(t, client, "taylor@example.test")
				link := appleLink(t, client, id)
				b := browser(client, "Apple")
				signIn(b, "taylor@example.test", password).AssertOK()
				signInAtApple(t, client, apple, browser(client, "Apple too")).AssertOK()

				remove(t, client, b, id, link)

				if revoked := apple.Revoked(); !slices.Equal(revoked, apple.RefreshTokens()) || len(ssoRows(t, client)) != 0 {
					t.Errorf("revoked %v of %v", revoked, apple.RefreshTokens())
				}
			})
		}
	})
	t.Run("revoked only once a permanent account deletion commits", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		id := createUser(t, client, "taylor@example.test")
		appleLink(t, client, id)
		signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK()
		taylor := loadUser(t, client, id)
		rollback := errors.New("keep the account")
		err := db.Transaction(client.Context(), func(ctx context.Context) error {
			if err := model.Delete(ctx, taylor); err != nil {
				return err
			}

			return rollback
		})
		if !errors.Is(err, rollback) || len(apple.Revoked()) != 0 || len(ssoRows(t, client)) != 1 {
			t.Fatalf("rolled-back account deletion lost the grant: %v", err)
		}

		if err := model.Delete(client.Context(), loadUser(t, client, id)); err != nil {
			t.Fatal(err)
		}
		if len(apple.RefreshTokens()) != 1 || !slices.Equal(apple.Revoked(), apple.RefreshTokens()) || len(ssoRows(t, client)) != 0 {
			t.Error("deleting the account should remove the link and revoke its refresh token exactly once")
		}
	})
	t.Run("revoked from the queue, encrypted, tried five times further apart", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		id := createUser(t, client, "taylor@example.test")
		appleLink(t, client, id)
		signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK()
		jobs := queuetest.New(client)

		if err := keyring.From[user](client.Context()).RevokeLinks(client.Context(), loadUser(t, client, id)); err != nil {
			t.Fatal(err)
		}

		pushed := jobs.Pushed[keyring.RevokeProviderTokenForTest]()
		if len(pushed) != 1 || pushed[0].Job.Provider != "apple" || strings.Contains(pushed[0].Job.Token, apple.RefreshTokens()[0]) {
			t.Fatalf("pushed %+v", pushed)
		}
		if plain, err := crypt.DecryptString(client.Context(), pushed[0].Job.Token); err != nil || plain != apple.RefreshTokens()[0] {
			t.Errorf("token %q %v", plain, err)
		}
		options := pushed[0].Job.JobOptions()
		if options.Tries != 5 || !slices.Equal(options.Backoff, []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour}) {
			t.Errorf("options %+v", options)
		}
		if len(apple.Revoked()) != 0 {
			t.Error("revoked at once")
		}
	})
	t.Run("removing the link even when Apple can't revoke, retrying, and revoking once it answers", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		id := createUser(t, client, "taylor@example.test")
		appleLink(t, client, id)
		signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK()
		apple.FailRevocation(503)

		if err := keyring.From[user](client.Context()).RevokeLinks(client.Context(), loadUser(t, client, id)); err != nil {
			t.Fatal(err)
		}
		if len(ssoRows(t, client)) != 0 || len(apple.Revoked()) != 0 {
			t.Errorf("rows %v, revoked %v", ssoRows(t, client), apple.Revoked())
		}

		encrypted, _ := crypt.EncryptString(client.Context(), "fake-refresh-later")
		job := keyring.RevokeProviderTokenForTest{Provider: "apple", Token: encrypted}
		client.Attempt(job).AssertFailed()
		apple.FailRevocation(0)
		client.Attempt(job, queuetest.Number(2)).AssertSucceeded()
		if revoked := apple.Revoked(); !slices.Equal(revoked, []string{"fake-refresh-later"}) {
			t.Errorf("revoked %v", revoked)
		}
	})
	t.Run("nothing to retry once the provider is gone, or the token unreadable", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		encrypted, _ := crypt.EncryptString(client.Context(), "fake-refresh-gone")

		client.Attempt(keyring.RevokeProviderTokenForTest{Provider: "gone", Token: encrypted}).AssertSucceeded()
		client.Attempt(keyring.RevokeProviderTokenForTest{Provider: "apple", Token: "not encrypted"}).AssertSucceeded()
		if len(apple.Revoked()) != 0 {
			t.Errorf("revoked %v", apple.Revoked())
		}
	})
	t.Run("revoking once the transaction the link went in commits, and not when it rolls back", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		id := createUser(t, client, "taylor@example.test")
		appleLink(t, client, id)
		signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK()
		k := keyring.From[user](client.Context())
		taylor := loadUser(t, client, id)

		rolledBack := db.Transaction(client.Context(), func(ctx context.Context) error {
			if err := k.RevokeLinks(ctx, taylor); err != nil {
				return err
			}

			return errors.New("rolled back")
		})
		if rolledBack == nil || len(apple.Revoked()) != 0 || len(ssoRows(t, client)) != 1 {
			t.Fatalf("err %v, revoked %v, rows %v", rolledBack, apple.Revoked(), ssoRows(t, client))
		}

		err := db.Transaction(client.Context(), func(ctx context.Context) error {
			if err := k.RevokeLinks(ctx, taylor); err != nil {
				return err
			}
			if len(apple.Revoked()) != 0 {
				t.Error("revoked before the commit")
			}

			return nil
		})
		if err != nil || !slices.Equal(apple.Revoked(), apple.RefreshTokens()) {
			t.Errorf("err %v, revoked %v", err, apple.Revoked())
		}
	})
	t.Run("the worker checks for a new link on the writer", func(t *testing.T) {
		app, writer := withReplica(t, 3600)
		appleLink(t, writer, 1)
		job := keyring.RevokeProviderTokenForTest{
			Provider: "apple", Token: "unused", CredentialID: ssoCredential("https://appleid.apple.com", appleSubject),
		}
		app.Attempt(job).AssertSucceeded()
	})
	t.Run("leaving the token alone once the user has linked the same Apple account again", func(t *testing.T) {
		client, apple, _ := appleApp(t)
		id := createUser(t, client, "taylor@example.test")
		appleLink(t, client, id)
		signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK()
		jobs := queuetest.New(client)
		if err := keyring.From[user](client.Context()).RevokeLinks(client.Context(), loadUser(t, client, id)); err != nil {
			t.Fatal(err)
		}
		pushed := jobs.Pushed[keyring.RevokeProviderTokenForTest]()
		if len(pushed) != 1 || pushed[0].Job.CredentialID != ssoCredential("https://appleid.apple.com", appleSubject) {
			t.Fatalf("pushed %+v", pushed)
		}

		// The user links it again before a retry of the job runs.
		appleLink(t, client, id)
		client.Attempt(pushed[0].Job).AssertSucceeded()

		if len(apple.Revoked()) != 0 {
			t.Errorf("revoked %v", apple.Revoked())
		}
	})
	t.Run("saying when Apple's revocation endpoint can't be reached", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple")))
		fake := httpclienttest.New(client).PreventStrayRequests()
		fake.Respond("https://appleid.apple.com/auth/revoke", httpclienttest.FailedConnection())
		apple.Answer(t, client, fake)
		encrypted, _ := crypt.EncryptString(client.Context(), "fake-refresh")

		result := client.Attempt(keyring.RevokeProviderTokenForTest{Provider: "apple", Token: encrypted}).AssertFailed()
		if failed, ok := errors.AsType[*keyring.SSOFailed](result.Err); !ok || failed.Reason != keyring.SSOUnavailable {
			t.Errorf("err %v", result.Err)
		}
	})
}

// notify posts a notification from Apple's servers.
func notify(client *laraveltest.Client, body map[string]any) *webtest.Response {
	return client.NewBrowser().WithHeader("Accept", "application/json").PostJSON("/auth/apple/notifications", body)
}

func TestAppleNotifications(t *testing.T) {
	setUp := func(t *testing.T) (*laraveltest.Client, *keyringtest.FakeIdentityProvider, string, *[]keyring.ProviderNotified[user]) {
		t.Helper()
		var notified []keyring.ProviderNotified[user]
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple")), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Listeners = append(options.Listeners, laravel.ListenAtDispatch(func(_ context.Context, e keyring.ProviderNotified[user]) error {
				notified = append(notified, e)

				return nil
			}))
		}))
		apple.Serve(t, client)
		link := appleLink(t, client, createUser(t, client, "taylor@example.test"))
		if _, err := db.Table("keyring_authenticators").Where("id", "=", link).Update(client.Context(), db.Values{"secret": mustEncrypt(t, client, "fake-refresh-kept")}); err != nil {
			t.Fatal(err)
		}

		return client, apple, link, &notified
	}

	t.Run("signing a user who stopped using Apple out, forgetting the token without revoking, and keeping the link", func(t *testing.T) {
		client, apple, link, notified := setUp(t)
		b := signedInBrowser(t, client, "Firefox")

		notify(client, apple.Notification(keyring.NotificationConsentRevoked, nil, nil)).AssertOK().AssertExactJSON(map[string]any{})

		if stored, _ := secretOf(t, client, link); len(ssoRows(t, client)) != 1 || stored != "" || len(apple.Revoked()) != 0 {
			t.Errorf("rows %v, stored %q, revoked %v", ssoRows(t, client), stored, apple.Revoked())
		}
		if signedIn(t, b) {
			t.Error("still signed in")
		}
		for _, row := range sessionRows(t, client) {
			if row.RevokedAt == nil || row.EndReason == nil || *row.EndReason != "provider_signed_out" {
				t.Errorf("session %+v", row)
			}
		}
		if logged := loggedOf(t, client, "provider_unlinked"); len(logged) != 0 || len(loggedOf(t, client, "sessions_revoked")) != 1 {
			t.Errorf("logged %+v", logged)
		}
		if len(*notified) != 1 || (*notified)[0].AuthenticatorID != link || !(*notified)[0].Notification.SignsOut() || (*notified)[0].Notification.Unlinks() {
			t.Errorf("notified %+v", *notified)
		}

		signInAtApple(t, client, apple, browser(client, "Apple")).AssertOK()
	})
	t.Run("unlinking and signing out a user who deleted their Apple Account, without revoking, even when it was their only way in", func(t *testing.T) {
		for _, kind := range []string{keyring.NotificationAccountDeleted, "account-deleted"} {
			t.Run(kind, func(t *testing.T) {
				client, apple, link, notified := setUp(t)
				b := signedInBrowser(t, client, "Firefox")
				if _, err := db.Table("users").Where("email", "=", "taylor@example.test").Update(client.Context(), db.Values{"password": nil}); err != nil {
					t.Fatal(err)
				}

				notify(client, apple.Notification(kind, nil, nil)).AssertOK().AssertExactJSON(map[string]any{})

				logged := loggedOf(t, client, "provider_unlinked")
				if len(ssoRows(t, client)) != 0 || len(apple.Revoked()) != 0 || len(logged) != 1 || logged[0].Severity != "notice" ||
					!sameJSON(client.Context(), text(logged[0].Meta), `{"name":"Apple (taylor@example.com)","provider":"apple","reason":"account-delete"}`) {
					t.Errorf("%s: rows %v, revoked %v, logged %+v", kind, ssoRows(t, client), apple.Revoked(), logged)
				}
				if signedIn(t, b) {
					t.Errorf("%s: still signed in", kind)
				}
				if len(*notified) != 1 || (*notified)[0].AuthenticatorID != link || !(*notified)[0].Notification.Unlinks() ||
					(*notified)[0].Notification.Type != keyring.NotificationAccountDeleted {
					t.Errorf("%s: notified %+v", kind, *notified)
				}
			})
		}
	})
	t.Run("leaving a link made after the event alone, however late Apple sends it", func(t *testing.T) {
		for _, kind := range []string{keyring.NotificationConsentRevoked, keyring.NotificationAccountDeleted} {
			t.Run(kind, func(t *testing.T) {
				client, apple, link, notified := setUp(t)
				b := signedInBrowser(t, client, "Firefox")
				sent := nowOf(client) - 600

				notify(client, apple.Notification(kind, map[string]any{"event_time": 0}, nil)).AssertOK()
				notify(client, apple.Notification(kind, map[string]any{"event_time": sent * 1000}, nil)).AssertOK()
				notify(client, apple.Notification(kind, map[string]any{"event_time": sent}, nil)).AssertOK()
				notify(client, apple.Notification(kind, map[string]any{"event_time": nil}, map[string]any{"iat": sent})).AssertOK()

				if stored, _ := secretOf(t, client, link); len(ssoRows(t, client)) != 1 || stored == "" || !signedIn(t, b) || len(*notified) != 0 {
					t.Errorf("%s: rows %v, stored %q, notified %v", kind, ssoRows(t, client), stored, *notified)
				}
			})
		}
	})
	t.Run("keeping a user who signed in with Apple again since signed in, however late the revocation comes", func(t *testing.T) {
		client, apple, link, notified := setUp(t)
		if _, err := db.Table("keyring_authenticators").Where("id", "=", link).Update(client.Context(), db.Values{"created_at": time.Unix(nowOf(client)-86400, 0).UTC()}); err != nil {
			t.Fatal(err)
		}
		revoked := nowOf(client) - 600

		// They stopped using Apple ten minutes ago, then signed in with it
		// again, before Apple's notification of the first came.
		b := browser(client, "Apple")
		signInAtApple(t, client, apple, b).AssertOK()
		_, token := secretOf(t, client, link)

		notify(client, apple.Notification(keyring.NotificationConsentRevoked, map[string]any{"event_time": revoked * 1000}, nil)).AssertOK()

		tokens := apple.RefreshTokens()
		if _, kept := secretOf(t, client, link); kept != token || token != tokens[len(tokens)-1] || !signedIn(t, b) || len(*notified) != 0 {
			t.Errorf("kept %q, token %q, notified %v", kept, token, *notified)
		}
	})
	t.Run("a late sign-out leaves expired sessions for the expiry sweep", func(t *testing.T) {
		client, apple, _, notified := setUp(t)
		signedInBrowser(t, client, "Expired")
		now := nowOf(client)
		row := sessionRows(t, client)[0]
		_, err := db.Table("keyring_sessions").Where("id", "=", row.ID).Update(client.Context(), db.Values{
			"authenticated_at": now - 3600, "expires_at": now,
		})
		if err != nil {
			t.Fatal(err)
		}

		notify(client, apple.Notification(keyring.NotificationConsentRevoked, map[string]any{"event_time": (now - 600) * 1000}, nil)).AssertOK()

		rows := sessionRows(t, client)
		if len(rows) != 1 || rows[0].RevokedAt != nil || rows[0].EndReason != nil || len(*notified) != 0 || len(loggedOf(t, client, "sessions_revoked")) != 0 {
			t.Error("an expired session was counted as signed out by Apple")
		}
	})
	t.Run("a late sign-out ends the earlier session and keeps the newer Apple sign-in", func(t *testing.T) {
		client, apple, link, notified := setUp(t)
		before := signedInBrowser(t, client, "Before")
		client.Travel(20 * time.Minute)
		revoked := nowOf(client) - 600
		since := browser(client, "Since")
		signInAtApple(t, client, apple, since).AssertOK()
		_, token := secretOf(t, client, link)

		notify(client, apple.Notification(keyring.NotificationConsentRevoked, map[string]any{"event_time": revoked * 1000}, nil)).AssertOK()

		if signedIn(t, before) || !signedIn(t, since) {
			t.Error("only the later Apple sign-in should remain")
		}
		if _, kept := secretOf(t, client, link); token == "" || kept != token || len(*notified) != 0 {
			t.Error("the new grant should stay intact without a provider notification")
		}
		rows := sessionRows(t, client)
		if len(rows) != 2 || rows[0].RevokedAt == nil || rows[0].EndReason == nil || *rows[0].EndReason != "provider_signed_out" || rows[1].RevokedAt != nil || rows[1].EndReason != nil {
			t.Errorf("sessions %+v", rows)
		}
		if logged := loggedOf(t, client, "sessions_revoked"); len(logged) != 1 {
			t.Errorf("logged %+v", logged)
		}
	})
	t.Run("allowing a minute of clock drift either side of the latest sign in with the link", func(t *testing.T) {
		// How long before the sign in the event happened, and whether it
		// acts.
		cases := []struct {
			before int64
			acts   bool
		}{{keyring.SSOLeewayForTest + 1, false}, {keyring.SSOLeewayForTest, true}, {5, true}, {-5, true}}
		for _, c := range cases {
			t.Run(strconv.FormatInt(c.before, 10), func(t *testing.T) {
				client, apple, link, notified := setUp(t)
				used := nowOf(client) - 300
				_, err := db.Table("keyring_authenticators").Where("id", "=", link).Update(client.Context(), db.Values{
					"created_at": time.Unix(used-86400, 0).UTC(), "last_used_at": time.Unix(used, 0).UTC(),
				})
				if err != nil {
					t.Fatal(err)
				}

				notify(client, apple.Notification(keyring.NotificationConsentRevoked, map[string]any{"event_time": used - c.before}, nil)).AssertOK()

				if stored, _ := secretOf(t, client, link); (stored == "") != c.acts || (len(*notified) == 1) != c.acts {
					t.Errorf("stored %q, notified %v", stored, *notified)
				}
			})
		}
	})
	t.Run("a grant renewed during the deletion listener survives", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple")), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
			options.Listeners = append(options.Listeners, laravel.Listen(func(ctx context.Context, e keyring.ProviderNotified[user]) error {
				// Another sign-in completed while the application handled the event.
				secret, err := crypt.EncryptString(ctx, "new-refresh")
				if err != nil {
					return err
				}
				_, err = db.Table("keyring_authenticators").Where("id", "=", e.AuthenticatorID).Update(ctx, db.Values{
					"last_used_at": date.Now(ctx).Add(2 * time.Minute), "secret": secret,
				})

				return err
			}))
		}))
		apple.Serve(t, client)
		link := appleLink(t, client, createUser(t, client, "taylor@example.test"))

		notify(client, apple.Notification(keyring.NotificationAccountDeleted, nil, nil)).AssertOK()

		if _, plain := secretOf(t, client, link); plain != "new-refresh" || len(loggedOf(t, client, "provider_unlinked")) != 0 {
			t.Error("the newer grant was removed or logged as unlinked")
		}
	})
	t.Run("acting on one whose work failed when Apple sends it again", func(t *testing.T) {
		// An ordinary listener runs once it's done, and one at dispatch
		// while it's under way: either failing sends Apple a 500.
		listeners := map[string]func(handle func(context.Context, keyring.ProviderNotified[user]) error) laravel.Listener{
			"Listen":           laravel.Listen[keyring.ProviderNotified[user]],
			"ListenAtDispatch": laravel.ListenAtDispatch[keyring.ProviderNotified[user]],
		}
		for name, listen := range listeners {
			t.Run(name, func(t *testing.T) {
				calls := 0
				apple := keyringtest.AppleIdentityProvider()
				client := newApp(t, quick(apple.Register("apple")), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
					options.Listeners = append(options.Listeners, listen(func(_ context.Context, e keyring.ProviderNotified[user]) error {
						calls++
						if calls == 1 {
							return errors.New("the listener failed")
						}

						return nil
					}))
				}))
				apple.Serve(t, client)
				appleLink(t, client, createUser(t, client, "taylor@example.test"))
				body := apple.Notification(keyring.NotificationAccountDeleted, nil, nil)

				notify(client, body).AssertStatus(http.StatusInternalServerError)
				if len(ssoRows(t, client)) != 1 {
					t.Fatalf("rows %v", ssoRows(t, client))
				}
				notify(client, body).AssertOK()

				if len(ssoRows(t, client)) != 0 || calls != 2 {
					t.Errorf("rows %v, calls %d", ssoRows(t, client), calls)
				}
			})
		}
	})
	t.Run("answering 503 to a copy that comes while the first is still being acted on, so a failure loses nothing", func(t *testing.T) {
		for name, fails := range map[string]bool{"the first succeeds": false, "the first fails": true} {
			t.Run(name, func(t *testing.T) {
				var client *laraveltest.Client
				var body map[string]any
				var copies []int
				apple := keyringtest.AppleIdentityProvider()
				client = newApp(t, quick(apple.Register("apple")), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
					options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.ProviderNotified[user]) error {
						if len(copies) > 0 {
							return nil
						}
						copies = append(copies, notify(client, body).Status)
						if fails {
							return errors.New("the listener failed")
						}

						return nil
					}))
				}))
				apple.Serve(t, client)
				appleLink(t, client, createUser(t, client, "taylor@example.test"))
				body = apple.Notification(keyring.NotificationAccountDeleted, nil, nil)

				first := notify(client, body)

				want := http.StatusOK
				if fails {
					want = http.StatusInternalServerError
				}
				if !slices.Equal(copies, []int{http.StatusServiceUnavailable}) || first.Status != want || (len(ssoRows(t, client)) == 1) != fails {
					t.Fatalf("copies %v, first %d, rows %v", copies, first.Status, ssoRows(t, client))
				}

				// Apple sends it again: acted on now if the first failed,
				// else a copy.
				notify(client, body).AssertOK()
				if len(ssoRows(t, client)) != 0 || len(loggedOf(t, client, "provider_unlinked")) != 1 {
					t.Errorf("rows %v, logged %v", ssoRows(t, client), loggedOf(t, client, "provider_unlinked"))
				}
			})
		}
	})
	t.Run("taking one for one of the notification audiences, such as the primary App ID", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple"), func(cfg *keyring.Config) {
			cfg.SSO.Providers[0].NotificationAudiences = []string{"", "com.example.app"}
		}))
		apple.Serve(t, client)
		appleLink(t, client, createUser(t, client, "taylor@example.test"))

		notify(client, apple.Notification(keyring.NotificationEmailDisabled, nil, map[string]any{"aud": "com.example.app"})).AssertOK()
		notify(client, apple.Notification(keyring.NotificationEmailDisabled, nil, map[string]any{"aud": "com.example.other"})).AssertStatus(http.StatusBadRequest)
		notify(client, apple.Notification(keyring.NotificationEmailDisabled, nil, map[string]any{"aud": ""})).AssertStatus(http.StatusBadRequest)
	})
	t.Run("answering 503 when Apple's keys can't be read, so Apple sends it again", func(t *testing.T) {
		client, apple, _, notified := setUp(t)
		body := apple.Notification(keyring.NotificationEmailDisabled, nil, nil)
		apple.Down()

		notify(client, body).AssertStatus(http.StatusServiceUnavailable)

		if len(*notified) != 0 {
			t.Errorf("notified %v", *notified)
		}
	})
	t.Run("asking Apple once while it can't be read, however many notifications come", func(t *testing.T) {
		client, apple, _, notified := setUp(t)
		client.FreezeSecond()
		if err := cache.Flush(client.Context()); err != nil {
			t.Fatal(err)
		}
		apple.Down()
		asked := func() int { return apple.DiscoveryFetches() + apple.KeyFetches() }

		for range 3 {
			notify(client, apple.Notification(keyring.NotificationConsentRevoked, nil, nil)).AssertStatus(http.StatusServiceUnavailable)
		}
		if asked() != 1 {
			t.Errorf("asked %d times", asked())
		}

		// Half a minute on, it's asked again.
		client.Travel(31 * time.Second)
		defer client.TravelBack()
		notify(client, apple.Notification(keyring.NotificationConsentRevoked, nil, nil)).AssertStatus(http.StatusServiceUnavailable)
		if asked() != 2 || len(*notified) != 0 {
			t.Errorf("asked %d times, notified %v", asked(), *notified)
		}
	})
	t.Run("answering 503 to one naming a key Apple's keys were read for in the last minute, so Apple sends it again", func(t *testing.T) {
		client, apple, link, notified := setUp(t)
		client.FreezeSecond()
		apple.SignedWithUnpublishedKey()

		// The keys are read again for it, and don't have it.
		notify(client, apple.Notification(keyring.NotificationConsentRevoked, nil, nil)).AssertStatus(http.StatusBadRequest)
		// They can't be read again yet, so it can't be checked.
		notify(client, apple.Notification(keyring.NotificationConsentRevoked, nil, nil)).AssertStatus(http.StatusServiceUnavailable)
		// A minute on, they're read again.
		client.Travel(61 * time.Second)
		defer client.TravelBack()
		notify(client, apple.Notification(keyring.NotificationConsentRevoked, nil, nil)).AssertStatus(http.StatusBadRequest)

		if _, kept := secretOf(t, client, link); kept != "fake-refresh-kept" || len(*notified) != 0 {
			t.Errorf("kept %q, notified %v", kept, *notified)
		}
	})
	t.Run("keeping whether a relay address forwards mail on the link", func(t *testing.T) {
		client, apple, link, notified := setUp(t)

		notify(client, apple.Notification(keyring.NotificationEmailDisabled, map[string]any{"email": "x7kq2m9p4d@privaterelay.appleid.com"}, nil)).AssertOK()
		if meta := linkMetaOf(t, client, link); !strings.Contains(meta, `"email_forwarding":false`) {
			t.Errorf("meta %s", meta)
		}
		notify(client, apple.Notification(keyring.NotificationEmailEnabled, nil, nil)).AssertOK()
		if meta := linkMetaOf(t, client, link); !strings.Contains(meta, `"email_forwarding":true`) {
			t.Errorf("meta %s", meta)
		}
		if len(*notified) != 2 || *(*notified)[0].Notification.Email != "x7kq2m9p4d@privaterelay.appleid.com" || (*notified)[0].Notification.Unlinks() {
			t.Errorf("notified %+v", *notified)
		}
		if logged := loggedOf(t, client, "provider_unlinked"); len(logged) != 0 {
			t.Errorf("logged %+v", logged)
		}
	})
	t.Run("acting on one once, however often it comes", func(t *testing.T) {
		client, apple, link, notified := setUp(t)
		body := apple.Notification(keyring.NotificationEmailDisabled, nil, nil)

		notify(client, body).AssertOK()
		if _, err := db.Table("keyring_authenticators").Where("id", "=", link).Update(client.Context(), db.Values{"meta": `{"provider":"apple","email_forwarding":true}`}); err != nil {
			t.Fatal(err)
		}
		notify(client, body).AssertOK()

		if meta := linkMetaOf(t, client, link); !strings.Contains(meta, `"email_forwarding":true`) || len(*notified) != 1 {
			t.Errorf("meta %s, notified %d", meta, len(*notified))
		}
	})
	t.Run("answering one for an account nobody linked, or of another type, doing nothing", func(t *testing.T) {
		client, apple, _, notified := setUp(t)

		notify(client, apple.Notification(keyring.NotificationConsentRevoked, map[string]any{"sub": "someone-else"}, nil)).AssertOK()
		notify(client, apple.Notification("something-new", nil, nil)).AssertOK()

		if len(ssoRows(t, client)) != 1 || len(*notified) != 0 {
			t.Errorf("rows %v, notified %v", ssoRows(t, client), *notified)
		}
	})
	t.Run("refusing one that isn't Apple's, for this app and recent", func(t *testing.T) {
		for name, body := range map[string]func(apple *keyringtest.FakeIdentityProvider, client *laraveltest.Client) map[string]any{
			"no payload": func(*keyringtest.FakeIdentityProvider, *laraveltest.Client) map[string]any { return map[string]any{} },
			"not a JWT": func(*keyringtest.FakeIdentityProvider, *laraveltest.Client) map[string]any {
				return map[string]any{"payload": "nope"}
			},
			"unsigned": func(apple *keyringtest.FakeIdentityProvider, _ *laraveltest.Client) map[string]any {
				return apple.Unsigned().Notification(keyring.NotificationConsentRevoked, nil, nil)
			},
			"another key": func(apple *keyringtest.FakeIdentityProvider, _ *laraveltest.Client) map[string]any {
				return apple.SignedWithUnpublishedKey().Notification(keyring.NotificationConsentRevoked, nil, nil)
			},
			"another issuer": func(apple *keyringtest.FakeIdentityProvider, _ *laraveltest.Client) map[string]any {
				return apple.Notification(keyring.NotificationConsentRevoked, nil, map[string]any{"iss": "https://idp.test"})
			},
			"another app": func(apple *keyringtest.FakeIdentityProvider, _ *laraveltest.Client) map[string]any {
				return apple.Notification(keyring.NotificationConsentRevoked, nil, map[string]any{"aud": "com.example.other"})
			},
			"earliest integer timestamp": func(apple *keyringtest.FakeIdentityProvider, _ *laraveltest.Client) map[string]any {
				return apple.Notification(keyring.NotificationConsentRevoked, nil, map[string]any{"iat": int64(math.MinInt64)})
			},
			"too old": func(apple *keyringtest.FakeIdentityProvider, client *laraveltest.Client) map[string]any {
				return apple.Notification(keyring.NotificationConsentRevoked, nil, map[string]any{"iat": nowOf(client) - 2*86400})
			},
			"from the future": func(apple *keyringtest.FakeIdentityProvider, client *laraveltest.Client) map[string]any {
				return apple.Notification(keyring.NotificationConsentRevoked, nil, map[string]any{"iat": nowOf(client) + 3600})
			},
			"no event": func(apple *keyringtest.FakeIdentityProvider, _ *laraveltest.Client) map[string]any {
				return apple.Notification(keyring.NotificationConsentRevoked, nil, map[string]any{"events": nil})
			},
			"no user": func(apple *keyringtest.FakeIdentityProvider, _ *laraveltest.Client) map[string]any {
				return apple.Notification(keyring.NotificationConsentRevoked, map[string]any{"sub": ""}, nil)
			},
		} {
			t.Run(name, func(t *testing.T) {
				client, apple, _, notified := setUp(t)

				notify(client, body(apple, client)).AssertStatus(http.StatusBadRequest)

				if len(ssoRows(t, client)) != 1 || len(*notified) != 0 {
					t.Errorf("%s: rows %v, notified %v", name, ssoRows(t, client), *notified)
				}
			})
		}
	})
	t.Run("taken without the session, under the limit on one address", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple"), func(cfg *keyring.Config) { cfg.Limits.ProviderNotifications = 1 }))
		apple.Serve(t, client)

		answer := notify(client, apple.Notification(keyring.NotificationEmailEnabled, nil, nil)).AssertOK()
		if set := answer.Header.Values("Set-Cookie"); len(set) != 0 {
			t.Errorf("set %v", set)
		}
		notify(client, apple.Notification(keyring.NotificationEmailEnabled, nil, nil)).AssertStatus(429)
	})
	t.Run("limited by the client IP the application works out", func(t *testing.T) {
		apple := keyringtest.AppleIdentityProvider()
		client := newApp(t, quick(apple.Register("apple"), fromFlyClientIP, func(cfg *keyring.Config) { cfg.Limits.ProviderNotifications = 1 }))
		apple.Serve(t, client)
		from := func(ip string) *webtest.Response {
			return client.NewBrowser().WithHeader("Accept", "application/json").WithHeader("Fly-Client-IP", ip).
				PostJSON("/auth/apple/notifications", apple.Notification(keyring.NotificationEmailEnabled, nil, nil))
		}

		from("198.51.100.7").AssertOK()
		from("198.51.100.7").AssertStatus(429).AssertJSONPath("reason", "throttled")
		from("203.0.113.9").AssertOK()
	})
	t.Run("only for a provider that sends them", func(t *testing.T) {
		client, _, _ := appleApp(t, keyringtest.NewFakeIdentityProvider("", "").Register("fake"))

		client.NewBrowser().PostJSON("/auth/fake/notifications", map[string]any{"payload": "x"}).AssertNotFound()
		client.NewBrowser().PostJSON("/auth/nobody/notifications", map[string]any{"payload": "x"}).AssertNotFound()
	})
}

// mustEncrypt is the text encrypted with the application's key.
func mustEncrypt(t testing.TB, client *laraveltest.Client, text string) string {
	t.Helper()

	encrypted, err := crypt.EncryptString(client.Context(), text)
	if err != nil {
		t.Fatal(err)
	}

	return encrypted
}

// linkMetaOf is a link's meta as it's stored.
func linkMetaOf(t testing.TB, client *laraveltest.Client, link string) string {
	t.Helper()

	for _, row := range ssoRows(t, client) {
		if row.ID == link && row.Meta != nil {
			return *row.Meta
		}
	}
	t.Fatalf("no link %s", link)

	return ""
}
