package keyringtest_test

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/eventtest"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/keyringtest"
)

// The fake identity provider: Keyring's single sign-on against a provider
// that answers as the real one would, with really signed ID tokens, as the
// PHP package's FakeIdentityProvider and the Rust crate's testing_idp.rs.

// signingOn is an application whose users sign in through idp as name,
// with its HTTP client answered by idp, the identities Keyring accepted
// noted, and its clock still.
func signingOn(t *testing.T, idp *keyringtest.FakeIdentityProvider, name string) (*laraveltest.Client, *keyringtest.Keyring[user], *eventtest.Fake) {
	t.Helper()

	client := newApp(t, keyring.New[user](idp.Register(name)))
	client.FreezeSecond()
	idp.Serve(t, client)

	return client, keyringtest.New[user](t, client), eventtest.New(client, eventtest.Only(keyring.ProviderIdentityAccepted[user]{}))
}

// redirect is where Keyring sends the browser to sign in at the provider.
func redirect(t *testing.T, b *laraveltest.Client, provider string) string {
	t.Helper()

	return b.GetJSON("/auth/" + provider + "/redirect").AssertOK().JSON[map[string]any]()["url"].(string)
}

// signedInThrough is a browser that went to the provider and came back
// approved, and the callback's answer.
func signedInThrough(t *testing.T, client *laraveltest.Client, idp *keyringtest.FakeIdentityProvider, provider string) (*laraveltest.Client, *webtest.Response) {
	t.Helper()

	b := browser(client)

	return b, b.Get(idp.Approve(redirect(t, b, provider)))
}

// acceptedFor reports whether Keyring accepted an identity for the
// subject.
func acceptedFor(events *eventtest.Fake, subject string) bool {
	return slices.ContainsFunc(events.Dispatched[keyring.ProviderIdentityAccepted[user]](), func(accepted keyring.ProviderIdentityAccepted[user]) bool {
		return accepted.Identity.Subject == subject
	})
}

func TestAnOIDCProviderSignsInItsDefaultUser(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client, kt, events := signingOn(t, idp, "fake")
	kt.Add(createUser(t, client, email), keyringtest.SSODefault())

	b, _ := signedInThrough(t, client, idp, "fake")

	if !signedIn(t, b) {
		t.Fatal("the provider's user didn't sign in")
	}
	if !acceptedFor(events, "248289761001") {
		t.Error("Keyring accepted no identity for the provider's user")
	}
	if idp.DiscoveryFetches() != 1 || idp.KeyFetches() != 1 {
		t.Errorf("Keyring read discovery %d times and the keys %d", idp.DiscoveryFetches(), idp.KeyFetches())
	}
	if at, ok := idp.AuthenticatedAt(); !ok || !at.Equal(client.Now()) {
		t.Errorf("the user signed in at the provider at %v, %v, want now", at, ok)
	}
}

func TestAnAccountNobodyLinkedSignsNobodyIn(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client, _, _ := signingOn(t, idp, "fake")
	createUser(t, client, email)

	if b, _ := signedInThrough(t, client, idp, "fake"); signedIn(t, b) {
		t.Error("an account nobody linked signed in")
	}
}

func TestGoogleSignsInWhoeverItSays(t *testing.T) {
	google := keyringtest.GoogleIdentityProvider("")
	client, kt, events := signingOn(t, google, "google")
	kt.Add(createUser(t, client, email), keyringtest.SSO("google", "google-42", "https://accounts.google.com", ""))
	google.SignIn(map[string]any{"sub": "google-42"})

	if b, _ := signedInThrough(t, client, google, "google"); !signedIn(t, b) || !acceptedFor(events, "google-42") {
		t.Error("Google's user didn't sign in")
	}
}

func TestMicrosoftSignsInFromItsTenant(t *testing.T) {
	microsoft := keyringtest.MicrosoftIdentityProvider("", "")
	client, kt, events := signingOn(t, microsoft, "microsoft")
	kt.Add(createUser(t, client, email), keyringtest.SSO("microsoft", "ms-42", microsoft.TokenIssuer(), ""))
	microsoft.SignIn(map[string]any{"sub": "ms-42"})

	if b, _ := signedInThrough(t, client, microsoft, "microsoft"); !signedIn(t, b) || !acceptedFor(events, "ms-42") {
		t.Error("Microsoft's user didn't sign in")
	}
}

func TestGitHubSaysWhoSignedInThroughItsAPI(t *testing.T) {
	github := keyringtest.GitHubIdentityProvider()
	client := newApp(t, keyring.New[user](github.Register("github")))
	client.FreezeSecond()
	fake := github.Serve(t, client)
	kt := keyringtest.New[user](t, client)
	events := eventtest.New(client, eventtest.Only(keyring.ProviderIdentityAccepted[user]{}))
	kt.Add(createUser(t, client, email), keyringtest.SSO("github", "7001", "https://github.com", ""))
	github.SignIn(map[string]any{"id": 7001, "login": "otwell"})

	if b, _ := signedInThrough(t, client, github, "github"); !signedIn(t, b) || !acceptedFor(events, "7001") {
		t.Error("GitHub's user didn't sign in")
	}
	fake.AssertSent(func(req *httpclienttest.Request) bool { return req.URL == "https://api.github.com/user" })
}

func TestWhatTheProviderSignsWrongSignsNobodyIn(t *testing.T) {
	for _, refused := range []struct {
		name   string
		change func(idp *keyringtest.FakeIdentityProvider)
		why    string
	}{
		{"expired", func(idp *keyringtest.FakeIdentityProvider) { idp.Expired() }, "The ID token has expired."},
		{"unsigned", func(idp *keyringtest.FakeIdentityProvider) { idp.Unsigned() }, "The ID token is signed with [none], which isn't allowed."},
		{"hmac", func(idp *keyringtest.FakeIdentityProvider) { idp.SignedWithPublicKeyAsSecret() }, "The ID token is signed with [HS256], which isn't allowed."},
		{"unpublished", func(idp *keyringtest.FakeIdentityProvider) { idp.SignedWithUnpublishedKey() }, "The ID token is not signed by any of the provider's keys."},
		{"audience", func(idp *keyringtest.FakeIdentityProvider) { idp.WithClaims(map[string]any{"aud": "someone-else"}) }, "The ID token is for another app."},
	} {
		t.Run(refused.name, func(t *testing.T) {
			idp := keyringtest.NewFakeIdentityProvider("", "")
			client, kt, _ := signingOn(t, idp, "fake")
			kt.Add(createUser(t, client, email), keyringtest.SSODefault())
			refused.change(idp)

			b, res := signedInThrough(t, client, idp, "fake")

			if signedIn(t, b) {
				t.Fatal("it signed in")
			}
			reported := slices.ContainsFunc(res.Reported, func(err error) bool {
				failed, ok := errors.AsType[*keyring.SSOFailed](err)

				return ok && strings.Contains(failed.Error(), refused.why)
			})
			if !reported {
				t.Errorf("Keyring reported %v, want %q", res.Reported, refused.why)
			}
		})
	}
}

func TestAFailedExchangeOrARefusalSignsNobodyIn(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client, kt, _ := signingOn(t, idp, "fake")
	kt.Add(createUser(t, client, email), keyringtest.SSODefault())

	b := browser(client)
	b.Get(idp.Deny(redirect(t, b, "fake"), ""))
	if signedIn(t, b) {
		t.Fatal("saying no signed in")
	}

	idp.FailExchange(400, "invalid_grant")
	if b, _ := signedInThrough(t, client, idp, "fake"); signedIn(t, b) {
		t.Error("a refused code signed in")
	}
}

func TestARotatedKeyIsReadAgain(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client, kt, _ := signingOn(t, idp, "fake")
	kt.Add(createUser(t, client, email), keyringtest.SSODefault())

	if b, _ := signedInThrough(t, client, idp, "fake"); !signedIn(t, b) || idp.KeyFetches() != 1 {
		t.Fatalf("the first sign in read the keys %d times", idp.KeyFetches())
	}

	idp.RotateKeys(true)
	if keys := idp.JWKS(); len(keys) != 1 {
		t.Fatalf("the key set lists %d keys", len(keys))
	}
	if b, _ := signedInThrough(t, client, idp, "fake"); !signedIn(t, b) || idp.KeyFetches() != 2 {
		t.Errorf("signing in with a new key read the keys %d times", idp.KeyFetches())
	}
}

func TestItSignsWithEachAlgorithm(t *testing.T) {
	for _, algorithm := range []string{"ES256", "RS256", "PS256", "EdDSA"} {
		t.Run(algorithm, func(t *testing.T) {
			idp := keyringtest.NewFakeIdentityProvider("https://rsa.idp.test", algorithm)
			client, kt, _ := signingOn(t, idp, "fake")
			kt.Add(createUser(t, client, email), keyringtest.SSO("fake", "248289761001", "https://rsa.idp.test", ""))

			if b, _ := signedInThrough(t, client, idp, "fake"); !signedIn(t, b) {
				t.Error("a token it signed didn't sign in")
			}
		})
	}
}

func TestItRefusesAnAuthorizationRequestThatIsntItsOwn(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	rec := &recorder{TB: t}
	idp.Serve(rec, newApp(t, keyring.New[user](idp.Register("fake"))))

	if callback := idp.Approve("https://elsewhere.test/authorize?client_id=x"); callback != "" {
		t.Errorf("another provider's request was approved: %s", callback)
	}
	if callback := idp.Approve("https://idp.test/authorize?response_type=code&client_id=someone-else"); callback != "" {
		t.Errorf("another client's request was approved: %s", callback)
	}
	failures := rec.failures()
	if len(failures) != 2 || !strings.Contains(failures[0], "is not this provider's authorization endpoint") || !strings.Contains(failures[1], "the client_id is not keyring-test-client") {
		t.Errorf("the refusals said %q", failures)
	}
}

func TestAFakedSSOSkipsTheProvider(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client, kt, events := signingOn(t, idp, "fake")
	link := kt.Add(createUser(t, client, email), keyringtest.SSODefault())
	fake := kt.Fake().Pass("sso")

	if b, _ := signedInThrough(t, client, idp, "fake"); !signedIn(t, b) {
		t.Fatal("the passed link didn't sign in")
	}
	fake.AssertVerified("sso")
	if acceptedFor(events, "248289761001") {
		t.Error("a faked sso accepted the provider's identity")
	}
	// Marked as used, as a real sign in through the provider would have it.
	if lastUsedAt(t, client, link.ID) == nil {
		t.Error("the passed link isn't marked as used")
	}
}

func TestAFailedSSOSignsNobodyIn(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client, kt, events := signingOn(t, idp, "fake")
	link := kt.Add(createUser(t, client, email), keyringtest.SSODefault())
	fake := kt.Fake().Fail("sso")

	if b, _ := signedInThrough(t, client, idp, "fake"); signedIn(t, b) {
		t.Fatal("the failed link signed in")
	}
	fake.AssertFailedTimes("sso", 1).AssertVerifiedTimes("sso", 0)
	if acceptedFor(events, "248289761001") {
		t.Error("a failed sso accepted the provider's identity")
	}
	if lastUsedAt(t, client, link.ID) != nil {
		t.Error("the failed link is marked as used")
	}
}

func TestAFakedSSOConfirms(t *testing.T) {
	idp := keyringtest.NewFakeIdentityProvider("", "")
	client, kt, events := signingOn(t, idp, "fake")
	link := kt.Add(createUser(t, client, email), keyringtest.SSODefault().Established())
	b := browser(client)
	signIn(b, email, password).AssertOK()
	client.Travel(time.Hour)
	t.Cleanup(func() { client.TravelBack() })
	fake := kt.Fake().Pass("sso")

	b.DeleteJSON("/danger").AssertStatus(423)
	challenge := b.GetJSON("/confirm/sso").AssertOK().JSON[map[string]any]()["props"].(map[string]any)["challenge"].(map[string]any)
	start, err := url.Parse(challenge["url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	authorize := b.GetJSON(start.Path + "?" + start.RawQuery).AssertOK().JSON[map[string]any]()["url"].(string)
	b.GetJSON(idp.Approve(authorize)).AssertOK().AssertJSONPath("status", "authenticated")

	b.DeleteJSON("/danger").AssertNoContent()
	fake.AssertVerifiedTimes("sso", 1)
	if acceptedFor(events, "248289761001") {
		t.Error("a faked sso confirm accepted the provider's identity")
	}
	if lastUsedAt(t, client, link.ID) == nil {
		t.Error("the passed link isn't marked as used")
	}
}

func TestRegisteringResolvesNoHost(t *testing.T) {
	var cfg keyring.Config
	keyringtest.NewFakeIdentityProvider("", "").Register("fake")(&cfg)

	for _, host := range []string{"idp.test", "accounts.google.com", "localhost"} {
		if addresses := cfg.SSO.ResolveHosts(t.Context(), host); len(addresses) != 0 {
			t.Errorf("%s resolves to %v", host, addresses)
		}
	}

	// Hosts the settings resolve already stay theirs.
	own := func(context.Context, string) []string { return []string{"10.0.0.1"} }
	cfg.SSO.ResolveHosts = own
	keyringtest.NewFakeIdentityProvider("", "").Register("other")(&cfg)
	if addresses := cfg.SSO.ResolveHosts(t.Context(), "idp.test"); !slices.Equal(addresses, []string{"10.0.0.1"}) {
		t.Errorf("the settings' own resolver was replaced: %v", addresses)
	}
}
