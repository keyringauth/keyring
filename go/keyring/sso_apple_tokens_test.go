package keyring_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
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

	t.Run("unlinking a user who left, without revoking", func(t *testing.T) {
		for _, kind := range []string{keyring.NotificationConsentRevoked, keyring.NotificationAccountDeleted} {
			t.Run(kind, func(t *testing.T) {
				client, apple, link, notified := setUp(t)

				notify(client, apple.Notification(kind, nil, nil)).AssertOK()

				logged := loggedOf(t, client, "provider_unlinked")
				if len(ssoRows(t, client)) != 0 || len(apple.Revoked()) != 0 || len(logged) != 1 || logged[0].Severity != "notice" ||
					*logged[0].Meta != `{"name":"Apple (taylor@example.com)","provider":"apple","reason":"`+kind+`"}` {
					t.Errorf("%s: rows %v, revoked %v, logged %+v", kind, ssoRows(t, client), apple.Revoked(), logged)
				}
				if len(*notified) != 1 || (*notified)[0].AuthenticatorID != link || !(*notified)[0].Notification.Unlinks() {
					t.Errorf("%s: notified %+v", kind, *notified)
				}
			})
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
