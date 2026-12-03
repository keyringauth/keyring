package keyringtest_test

import (
	"encoding/json"
	"net/url"
	"slices"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	"github.com/keyringphp/keyring/go/keyring"
	"github.com/keyringphp/keyring/go/keyring/keyringtest"
	"github.com/keyringphp/keyring/go/keyring/totp"
)

// Acting as a session that proved something, the factory, TOTP codes, the
// errors a response gave and the instant timebox, as the PHP package's
// InteractsWithKeyring and the Rust crate's testing_acting.rs.

// appSecret is a TOTP secret the tests know.
const appSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

func acting(t *testing.T) (*laraveltest.Client, *keyringtest.Keyring[user], *user) {
	t.Helper()

	client := newApp(t, keyring.New[user](passkeysOn))
	kt := keyringtest.New[user](t, client)

	return client, kt, createUser(t, client, email)
}

// asJSON is the client asking for JSON.
func asJSON(client *laraveltest.Client) *laraveltest.Client {
	return client.WithHeader("Accept", "application/json")
}

// verified is what the session the response ended with proved, by key.
func verified(t testing.TB, res *webtest.Response) map[string]map[string]any {
	t.Helper()

	if res.Request == nil || !res.Request.HasSession() {
		t.Fatal("the response has no session")
	}
	proved, ok := res.Request.Session().Value[map[string]map[string]any]("keyring.verified")
	if !ok {
		t.Fatal("the session proved nothing")
	}

	return proved
}

func TestALevelReachesTheRoutesThatAskForIt(t *testing.T) {
	_, kt, taylor := acting(t)

	asJSON(kt.ActingAs(taylor, keyringtest.Assurance(keyring.AAL2))).GetJSON("/aal2").AssertNoContent()
	asJSON(kt.ActingAs(taylor, keyringtest.Assurance(keyring.AAL1))).GetJSON("/aal1").AssertNoContent()
	// Short of it, and with nothing to reach it with: sent to enroll.
	asJSON(kt.ActingAs(taylor, keyringtest.Assurance(keyring.AAL1))).GetJSON("/aal2").AssertStatus(403)
	asJSON(kt.ActingAs(taylor, keyringtest.Assurance(0))).GetJSON("/aal1").AssertStatus(423)
	// The zero Proofs is a password, now.
	asJSON(kt.ActingAs(taylor, keyringtest.Proofs{})).GetJSON("/aal1").AssertNoContent()
}

func TestAPlainActingAsProvesNothing(t *testing.T) {
	client, kt, taylor := acting(t)

	asJSON(kt.ActingAs(taylor)).DeleteJSON("/danger").AssertStatus(423)
	asJSON(client.ActingAs(taylor)).DeleteJSON("/danger").AssertStatus(423)
}

func TestAAL3IsAnAttestedKeyThatVerifiedTheUser(t *testing.T) {
	_, kt, taylor := acting(t)

	res := asJSON(kt.ActingAs(taylor, keyringtest.Assurance(keyring.AAL3))).GetJSON("/aal3").AssertNoContent()

	key := verified(t, res)["security-key"]
	if categories, _ := json.Marshal(key["categories"]); string(categories) != `["possession","inherence"]` || key["attested"] != true || key["device_bound"] != true || key["phishing_resistant"] != true {
		t.Errorf("the session proved %v", key)
	}
}

func TestFreshAtSetsWhenItWasProved(t *testing.T) {
	client, kt, taylor := acting(t)
	client.FreezeSecond()
	anHourAgo := client.Now().Add(-time.Hour)

	asJSON(kt.ActingAs(taylor, keyringtest.Assurance(keyring.AAL2).FreshAt(anHourAgo))).DeleteJSON("/danger").AssertStatus(423)
	asJSON(kt.ActingAs(taylor, keyringtest.Proofs{})).DeleteJSON("/danger").AssertNoContent()
	// Still AAL2 an hour on, but nothing recent.
	asJSON(kt.ActingAs(taylor, keyringtest.Assurance(keyring.AAL2).FreshAt(anHourAgo))).GetJSON("/aal2").AssertNoContent()
}

func TestItActsAsASessionVerifiedWithRealAuthenticators(t *testing.T) {
	client, kt, taylor := acting(t)
	client.FreezeSecond()
	app := kt.Add(taylor, keyringtest.TOTP())
	fiveMinutesAgo := client.Now().Add(-5 * time.Minute)

	res := asJSON(kt.ActingAs(taylor, keyringtest.VerifiedWith(app).FreshAt(fiveMinutesAgo))).GetJSON("/aal2").AssertNoContent()

	proved := verified(t, res)
	keys := slices.Sorted(func(yield func(string) bool) {
		for key := range proved {
			if !yield(key) {
				return
			}
		}
	})
	if want := slices.Sorted(slices.Values([]string{"password", app.ID})); !slices.Equal(keys, want) {
		t.Errorf("the session proved %v, want %v", keys, want)
	}
	if proved[app.ID]["authenticator"] != app.ID {
		t.Errorf("the app's proof names %v", proved[app.ID]["authenticator"])
	}
	for key, proof := range proved {
		if proof["at"] != float64(fiveMinutesAgo.Unix()) {
			t.Errorf("%s was proved at %v, want %d", key, proof["at"], fiveMinutesAgo.Unix())
		}
	}

	// Proved now, it's fresh enough for the route that wants five minutes.
	asJSON(kt.ActingAs(taylor, keyringtest.VerifiedWith(app))).DeleteJSON("/danger").AssertNoContent()
}

func TestAPasskeyItVerifiedWithCountsAsOne(t *testing.T) {
	_, kt, taylor := acting(t)
	passkey := kt.Add(taylor, keyringtest.Passkey(false).Established())

	asJSON(kt.ActingAs(taylor, keyringtest.VerifiedWith(passkey))).GetJSON("/aal2-device-bound").AssertNoContent()
	asJSON(kt.ActingAs(taylor, keyringtest.Assurance(keyring.AAL2))).GetJSON("/aal2-device-bound").AssertStatus(423)
}

func TestAnUnconfirmedAuthenticatorProvesNothing(t *testing.T) {
	client, kt, taylor := acting(t)
	app := kt.Add(taylor, keyringtest.TOTP().Unconfirmed())

	rec := &recorder{TB: t}
	fatally(func() { keyringtest.New[user](rec, client).Session(keyringtest.VerifiedWith(app)) })

	if failures := rec.failures(); len(failures) != 1 {
		t.Errorf("acting as a session verified with an unconfirmed app said %q", failures)
	}
}

func TestTOTPCodeGivesTheCodeAnAppWouldShow(t *testing.T) {
	client, kt, taylor := acting(t)
	app := kt.Add(taylor, keyringtest.TOTP())

	b := browser(client)
	signIn(b, email, password).AssertStatus(202)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(app, 0)}).AssertOK()

	if code, ok := keyringtest.TOTPCodeFor(app.Secret, totp.SHA1, client.Now(), 0); !ok || code != kt.TOTPCode(app, 0) {
		t.Errorf("the secret's code is %q, %v, want the app's %q", code, ok, kt.TOTPCode(app, 0))
	}
	if kt.TOTPCode(app, 1) == kt.TOTPCode(app, 0) {
		t.Error("the next step's code is this one's")
	}
}

func TestAnAppsDigestIsTheOneItWasSetUpWith(t *testing.T) {
	client, kt, taylor := acting(t)
	app := kt.Add(taylor, keyringtest.TOTPWithSecret(appSecret).Algorithm(totp.SHA256))

	sha256Code, _ := keyringtest.TOTPCodeFor(appSecret, totp.SHA256, client.Now(), 0)
	sha1Code, _ := keyringtest.TOTPCodeFor(appSecret, totp.SHA1, client.Now(), 0)
	if kt.TOTPCode(app, 0) != sha256Code || kt.TOTPCode(app, 0) == sha1Code {
		t.Errorf("the app's code is %q, want SHA-256's %q, not SHA-1's %q", kt.TOTPCode(app, 0), sha256Code, sha1Code)
	}
	if found := kt.Authenticator(app.ID); found.Secret != appSecret || found.Algorithm != totp.SHA256 {
		t.Errorf("found %+v", found)
	}

	b := browser(client)
	signIn(b, email, password).AssertStatus(202)
	b.PostJSON("/login/challenge/totp", map[string]any{"code": kt.TOTPCode(app, 0)}).AssertOK()
}

func TestRecoveryCodesAcceptTheCodesMadeForThem(t *testing.T) {
	client, kt, taylor := acting(t)
	kt.Add(taylor, keyringtest.TOTP())
	codes := kt.Add(taylor, keyringtest.RecoveryCodes())
	if len(codes.Codes) != 8 {
		t.Fatalf("the set has %d codes", len(codes.Codes))
	}

	b := browser(client)
	signIn(b, email, password).AssertStatus(202)
	b.PostJSON("/login/challenge/recovery", map[string]any{"code": codes.Codes[1]}).AssertOK()
}

func TestTheFactoryStoresEachState(t *testing.T) {
	client, kt, taylor := acting(t)
	client.FreezeSecond()

	emailed := kt.Add(taylor, keyringtest.EmailCode().Unconfirmed())
	sso := kt.Add(taylor, keyringtest.SSODefault().Established())
	named := kt.Add(taylor, keyringtest.Passkey(true).Named("Work laptop").Default())

	type row struct {
		Factor       string     `db:"factor"`
		Name         string     `db:"name"`
		IsDefault    bool       `db:"is_default"`
		Meta         *string    `db:"meta"`
		CredentialID *string    `db:"credential_id"`
		ConfirmedAt  *time.Time `db:"confirmed_at"`
		CreatedAt    time.Time  `db:"created_at"`
		UserID       int64      `db:"authenticatable_id"`
		Type         string     `db:"authenticatable_type"`
	}
	stored := func(id string) row {
		t.Helper()

		found, err := db.Table("keyring_authenticators").Select("factor", "name", "is_default", "meta", "credential_id", "confirmed_at", "created_at", "authenticatable_id", "authenticatable_type").
			Where("id", "=", id).Get[row](client.Context())
		if err != nil || len(found) != 1 {
			t.Fatalf("%v, %v", found, err)
		}

		return found[0]
	}

	if got := stored(emailed.ID); got.Factor != "email-code" || got.ConfirmedAt != nil || got.UserID != taylor.ID || got.Type != `App\Models\User` {
		t.Errorf("the emailed code is %+v", got)
	}
	got := stored(sso.ID)
	if got.CredentialID == nil || *got.CredentialID != "sso:"+sha256Hex("https://idp.test\x00248289761001") || got.Name != "Single sign-on (taylor@example.com)" {
		t.Errorf("the link is %+v", got)
	}
	if !got.CreatedAt.Before(client.Now().AddDate(0, 0, -27)) {
		t.Errorf("the established link was made %v", got.CreatedAt)
	}
	got = stored(named.ID)
	var meta map[string]any
	if got.Meta != nil {
		_ = json.Unmarshal([]byte(*got.Meta), &meta)
	}
	if got.Name != "Work laptop" || !got.IsDefault || meta["backup_eligible"] != true || meta["user_verified"] != true {
		t.Errorf("the passkey is %+v, %v", got, meta)
	}
	if found := kt.Authenticator(named.ID); found.UserID != taylor.ID || found.Factor != "passkey" {
		t.Errorf("found %+v", found)
	}
}

func TestErrorsOfReadsWhatARefusalFlashedOrAnswered(t *testing.T) {
	client, _, _ := acting(t)

	page := client.NewBrowser().Post("/login", url.Values{"email": {email}, "password": {"wrong"}})
	flashed := keyringtest.ErrorsOf(page)
	if len(flashed) == 0 {
		t.Fatalf("a refused form flashed no errors: %d %s", page.Status, page.Body)
	}

	answered := keyringtest.ErrorsOf(signIn(browser(client), "nobody@example.test", "wrong"))

	if flashed.First("email") == "" || flashed.First("email") != answered.First("email") {
		t.Errorf("the form flashed %q and JSON answered %q", flashed.First("email"), answered.First("email"))
	}
	if flashed.First("password") != "" || len(flashed["email"]) != 1 {
		t.Errorf("the form flashed %v", flashed)
	}
}

func TestAnInstantTimeboxAnswersARefusalAtOnce(t *testing.T) {
	client := newApp(t, keyring.New[user](func(cfg *keyring.Config) { cfg.Timebox = 400 * time.Millisecond }))
	createUser(t, client, email)
	refuse := func() time.Duration {
		started := time.Now()
		signIn(browser(client), email, "wrong").AssertStatus(422)

		return time.Since(started)
	}

	if took := refuse(); took < 400*time.Millisecond {
		t.Errorf("a refusal took %v before the timebox was instant", took)
	}
	kt := keyringtest.New[user](t, client)
	if took := refuse(); took >= 400*time.Millisecond {
		t.Errorf("a refusal took %v with the timebox instant", took)
	}
	if timebox := kt.Keyring().Config().Timebox; timebox != 400*time.Millisecond {
		t.Errorf("the timebox setting is %v, want it left at 400ms", timebox)
	}
}
