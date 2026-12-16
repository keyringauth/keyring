package keyring_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"go.laravel.com/auth"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/mailtest"

	keyring "keyringauth.com/go"
)

// ForceRemoveAuthenticator, ForceRemoveAuthenticators and
// ForceRemoveAllAuthenticators, the PHP package's
// AuthenticatorChanges::forceRemove(), forceRemoveFactor() and
// forceRemoveAll(): the
// application's own code removing sign-in methods as Keyring's own removal
// does, whatever the policy, the freeze or the password would say.

func TestForcingOneOffDoesWhatKeyringsOwnRemovalDoes(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	// Established, so taking it starts the freeze over.
	app := addTotp(t, client, id, 30)
	addRecoveryCodes(t, client, id)
	now := date.Now(client.Context()).UTC()
	if err := db.Table("keyring_failure_counts").Insert(client.Context(), db.Values{
		"id": "01kmfailure000000000000000", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"factor": "totp", "authenticator": app, "failures": 3, "known_failures": 0, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	// The last second factor, without the password.
	removed, err := keyring.From[user](client.Context()).ForceRemoveAuthenticator(client.Context(), taylor(t, client), app)
	if err != nil {
		t.Fatal(err)
	}

	if len(removed) != 2 || removed[0].ID != app || removed[0].Factor != "totp" || removed[1].Factor != "recovery" {
		t.Errorf("it removed %+v, want the app and its recovery codes", removed)
	}
	if left, _ := db.Table("keyring_authenticators").Count(client.Context()); left != 0 {
		t.Errorf("%d authenticators are left", left)
	}
	if counts, _ := db.Table("keyring_failure_counts").Count(client.Context()); counts != 0 {
		t.Error("the app's failures in a row outlived it")
	}
	// Announced once, as the user's own removal of it is.
	if logged := loggedOf(t, client, "authenticator_removed"); len(logged) != 1 {
		t.Errorf("the log has %+v", logged)
	}
	if subjects := subjectsTo(fake, "taylor@example.test"); !slices.Equal(subjects, []string{"A sign-in method was removed"}) {
		t.Errorf("the user was sent %v", subjects)
	}
	if changed, _ := db.Table("keyring_sign_in_changes").Count(client.Context()); changed != 1 {
		t.Error("taking an established factor didn't start the freeze over")
	}
}

func TestForcingOffOneThatIsntTheUsersRemovesNothing(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	theirs := addTotp(t, client, createUser(t, client, "other@example.test"), 0)

	removed, err := keyring.From[user](client.Context()).ForceRemoveAuthenticator(client.Context(), taylor(t, client), theirs)
	if err != nil {
		t.Fatal(err)
	}

	if len(removed) != 0 {
		t.Errorf("it removed %+v", removed)
	}
	if left, _ := db.Table("keyring_authenticators").Count(client.Context()); left != 1 {
		t.Error("someone else's authenticator was removed")
	}
}

func TestForcingOffEveryOneOfAFactorOrEveryOneTheUserHas(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	addAuthenticator(t, client, id, db.Values{"factor": "sso", "name": "Google", "credential_id": "google"})
	addAuthenticator(t, client, id, db.Values{"factor": "sso", "name": "GitHub", "credential_id": "github"})
	addTotp(t, client, id, 0)
	addRecoveryCodes(t, client, id)
	other := createUser(t, client, "other@example.test")
	addAuthenticator(t, client, other, db.Values{"factor": "sso", "name": "Google", "credential_id": "theirs"})
	k := keyring.From[user](client.Context())

	links, err := k.ForceRemoveAuthenticators(client.Context(), taylor(t, client), "sso")
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 2 || links[0].Factor != "sso" || links[1].Factor != "sso" {
		t.Errorf("it removed %+v, want the two links", links)
	}
	if left := factorsOf(t, client, id); !slices.Equal(left, []string{"recovery", "totp"}) {
		t.Errorf("the user has %v left", left)
	}

	client.Travel(time.Second)
	rest, err := k.ForceRemoveAllAuthenticators(client.Context(), taylor(t, client))
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 2 {
		t.Errorf("it removed %+v, want the app and its recovery codes", rest)
	}
	if left := factorsOf(t, client, id); len(left) != 0 {
		t.Errorf("the user has %v left", left)
	}
	if left := factorsOf(t, client, other); !slices.Equal(left, []string{"sso"}) {
		t.Errorf("the other user has %v left", left)
	}
	// One for each link and one for the app, whose recovery codes went with it.
	if logged := loggedOf(t, client, "authenticator_removed"); len(logged) != 3 {
		t.Errorf("the log has %d removals", len(logged))
	}
}

func TestForcingOffEveryOneOfNoFactorIsRefusedRatherThanRemovingEveryOne(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 0)

	removed, err := keyring.From[user](client.Context()).ForceRemoveAuthenticators(client.Context(), taylor(t, client), "")

	if err == nil || !strings.Contains(err.Error(), "ForceRemoveAllAuthenticators") || len(removed) != 0 {
		t.Errorf("it removed %+v (%v), want it refused, naming ForceRemoveAllAuthenticators", removed, err)
	}
	if left := factorsOf(t, client, id); !slices.Equal(left, []string{"totp"}) {
		t.Errorf("the user has %v left", left)
	}
	if logged := loggedOf(t, client, "authenticator_removed"); len(logged) != 0 {
		t.Errorf("the log has %d removals", len(logged))
	}
}

func TestForcingOffUnconfirmedOnesTakesThemToo(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 0)
	app := addAuthenticator(t, client, id, db.Values{"factor": "totp", "name": "Unconfirmed", "confirmed_at": nil})
	addAuthenticator(t, client, id, db.Values{"factor": "passkey", "name": "Unconfirmed", "confirmed_at": nil})
	k := keyring.From[user](client.Context())

	removed, err := k.ForceRemoveAuthenticator(client.Context(), taylor(t, client), app)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0].ID != app {
		t.Errorf("it removed %+v, want the unconfirmed app", removed)
	}
	if logged := loggedOf(t, client, "authenticator_removed"); len(logged) != 1 {
		t.Errorf("the log has %d removals", len(logged))
	}

	rest, err := k.ForceRemoveAllAuthenticators(client.Context(), taylor(t, client))
	if err != nil {
		t.Fatal(err)
	}
	if len(rest) != 2 {
		t.Errorf("it removed %+v, want the app and the unconfirmed passkey", rest)
	}
	if left := factorsOf(t, client, id); len(left) != 0 {
		t.Errorf("the user has %v left", left)
	}
}

// The reset runs its action under the lock on the user, which removing
// takes as well: inside it, removing runs under the lock that's held
// rather than waiting for itself until the action's deadline.
func TestForcingOffFromTheApplicationsResetActionDoesntWaitOnTheResetsLock(t *testing.T) {
	var removed []keyring.AuthenticatorRemoved[user]
	var removing error
	client := newApp(t, passwords(passwordAction{after: func(ctx context.Context) {
		u, err := auth.ModelUsers[user]{}.FindForLogin(ctx, "taylor@example.test")
		if err != nil {
			removing = err

			return
		}
		removed, removing = keyring.From[user](ctx).ForceRemoveAllAuthenticators(ctx, u)
	}}))
	client.FreezeSecond()
	mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	addTotp(t, client, id, 0)
	addRecoveryCodes(t, client, id)
	storeResetLink(t, client, "taylor@example.test", resetToken, 0)

	started := time.Now()
	browser(client, "Browser 1").PostJSON("/reset-password", resetting("taylor@example.test", resetToken, fresh)).AssertOK()

	if took := time.Since(started); took > 5*time.Second {
		t.Errorf("the reset took %s", took)
	}
	if removing != nil || len(removed) != 2 {
		t.Errorf("it removed %+v (%v), want the app and its recovery codes", removed, removing)
	}
	if left := factorsOf(t, client, id); len(left) != 0 {
		t.Errorf("the user has %v left", left)
	}
}

func TestForcingOneOffStopsTrustingTheUsersDevices(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	app := addTotp(t, client, id, 0)
	now := client.Now().UTC().Truncate(time.Second)
	if err := db.Table("keyring_devices").Insert(client.Context(), db.Values{
		"id": "01jaaaaaaaaaaaaaaaaaaaaaaa", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"token_hash": strings.Repeat("0", 64), "trusted_until": now.Add(24 * time.Hour),
		"first_seen_at": now, "last_seen_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	if _, err := keyring.From[user](client.Context()).ForceRemoveAuthenticator(client.Context(), taylor(t, client), app); err != nil {
		t.Fatal(err)
	}

	if trusted := trustedDevices(t, client); len(trusted) != 0 {
		t.Errorf("%v are still trusted", trusted)
	}
}

// subjectsTo is the subjects of the mail queued to the address.
func subjectsTo(fake *mailtest.Fake, address string) []string {
	var subjects []string
	for _, sent := range queuedTo(fake, address) {
		subjects = append(subjects, sent.Subject)
	}

	return subjects
}

func TestForcingOffOneOfAFactorKeyringForGoCantCheckCountsAsOneItCountsOn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	unknown := addAuthenticator(t, client, id, db.Values{"factor": "made-up", "name": "Unknown", "credential_id": "unknown"})
	addTotp(t, client, id, 0)

	removed, err := keyring.From[user](client.Context()).ForceRemoveAuthenticator(client.Context(), taylor(t, client), unknown)
	if err != nil {
		t.Fatal(err)
	}

	if len(removed) != 1 || removed[0].Factor != "made-up" {
		t.Errorf("it removed %+v, want the unknown one", removed)
	}
	if left := factorsOf(t, client, id); !slices.Equal(left, []string{"totp"}) {
		t.Errorf("the user has %v left", left)
	}
	if changed, _ := db.Table("keyring_sign_in_changes").Count(client.Context()); changed != 1 {
		t.Error("taking one Keyring can't check didn't start the freeze over")
	}
}

func TestForceRemoveDeletesDormantEmailCodeRowsWhenCodesSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Factors.EmailCodes = keyring.EmailCodesAsSignIn()
	}))
	mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	dormant := addAuthenticator(t, client, id, db.Values{"factor": "email-code", "name": "Email"})

	removed, err := keyring.From[user](client.Context()).ForceRemoveAuthenticators(client.Context(), taylor(t, client), "email-code")
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 1 || removed[0].ID != dormant {
		t.Fatalf("removed %+v, want dormant email-code row %s", removed, dormant)
	}
	if left := factorsOf(t, client, id); len(left) != 0 {
		t.Errorf("the user still has %v left", left)
	}
}
