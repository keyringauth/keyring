package keyring_test

import (
	"context"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/laraveltest"

	keyring "keyringauth.com/go"
)

// Trusting a device, as the PHP package's "don't ask again on this
// device": asked for with a right answer at any step of a sign in, and
// given, for Devices.TrustFor, once the sign in proved two factors.

// trustFor is how long the tests' devices are trusted: Devices.TrustFor's
// default.
const trustFor = 30 * 24 * time.Hour

// trustedUntil is when each device's trust runs out, by ID, nil for one
// that isn't trusted.
func trustedUntil(t testing.TB, client *laraveltest.Client) map[string]*time.Time {
	t.Helper()

	type row struct {
		ID    string     `db:"id"`
		Until *time.Time `db:"trusted_until"`
	}
	rows, err := db.Select[row](client.Context(), "select id, trusted_until from keyring_devices")
	if err != nil {
		t.Fatal(err)
	}

	until := map[string]*time.Time{}
	for _, row := range rows {
		until[row.ID] = row.Until
	}

	return until
}

// answerTrusting answers the challenge for factor with a code, asking to
// trust the device.
func answerTrusting(b *laraveltest.Client, factor, code string) *laraveltest.Client {
	b.PostJSON("/login/challenge/"+factor, map[string]any{"code": code, "trust": true}).AssertOK()

	return b
}

// trustedFrom is when a device trusted now runs out.
func trustedFrom(client *laraveltest.Client) time.Time {
	return client.Now().UTC().Truncate(time.Second).Add(trustFor)
}

func TestARightCodeWithTrustTrustsTheDeviceForTrustFor(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.GetJSON("/login/challenge").AssertOK().AssertJSONPath("props.canTrustDevice", true)

	answerTrusting(b, "totp", code(client, 0))

	device := deviceOn(t, client, "Browser 1")
	until := trustedUntil(t, client)[device]
	if until == nil || !until.Equal(trustedFrom(client)) {
		t.Errorf("the device is trusted until %v, want %v", until, trustedFrom(client))
	}
	if listed := listedDevices(t, b); len(listed) != 1 || listed[0]["trusted"] != true {
		t.Errorf("the devices are listed as %v, want this one trusted", listed)
	}
}

func TestTrustAskedForWithThePasswordCountsOnceTheCodeIsRight(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "trust": true}).AssertStatus(202)
	answer(b, "totp", code(client, 0)).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until == nil || !until.Equal(trustedFrom(client)) {
		t.Errorf("the device is trusted until %v, want %v", until, trustedFrom(client))
	}
}

func TestTrustAndRememberMeAskedForWithPaddedWordsAreTrimmedAsLaravelTrimsThem(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "remember": " On\u00ad\n", "trust": "\u200bYes\t"}).AssertStatus(202)
	answer(b, "totp", code(client, 0)).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until == nil || !until.Equal(trustedFrom(client)) {
		t.Errorf("the device is trusted until %v, want %v", until, trustedFrom(client))
	}
	if rows := sessionRows(t, client); len(rows) != 1 || !rows[0].Remembered {
		t.Errorf("the records are %+v, want one remembered", rows)
	}
}

func TestTrustAskedForWithAWrongAnswerIsntKept(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	b.PostJSON("/login/challenge/totp", map[string]any{"code": "000000", "trust": true}).AssertUnprocessable()
	answer(b, "totp", code(client, 0)).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until != nil {
		t.Errorf("the device is trusted until %v, though trust came only with a wrong code", until)
	}
}

func TestWithoutTrustTheDeviceIsntTrusted(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")

	answer(b, "totp", code(client, 0)).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until != nil {
		t.Errorf("the device is trusted until %v, though nobody asked", until)
	}
}

func TestAPasswordAloneNeverEarnsTrust(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	b.PostJSON("/login", map[string]any{"email": "taylor@example.test", "password": password, "trust": true}).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until != nil {
		t.Errorf("the device is trusted until %v after a password alone", until)
	}
}

func TestWithoutTrustForNoDeviceIsTrusted(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) { cfg.Devices.TrustFor = 0 }))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	b.GetJSON("/login/challenge").AssertOK().AssertJSONPath("props.canTrustDevice", false)

	answerTrusting(b, "totp", code(client, 0))

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until != nil {
		t.Errorf("the device is trusted until %v with Devices.TrustFor at 0", until)
	}
}

func TestAConfirmNeverTrustsTheDevice(t *testing.T) {
	parallel(t)

	client := steppingUp(t, quick(withDevices))
	userWithApp(t, client, "taylor@example.test")
	b := atAAL2WithApp(t, client, "Browser 1")
	client.Travel(stale)
	b.GetJSON("/confirm").AssertOK().AssertJSONPath("props.canTrustDevice", false)

	b.PostJSON("/confirm/totp", map[string]any{"code": code(client, 0), "trust": true}).AssertOK()

	if until := trustedUntil(t, client)[deviceOn(t, client, "Browser 1")]; until != nil {
		t.Errorf("a confirm trusted the device until %v", until)
	}
}

func TestASignInEndedByAChangeMeanwhileLeavesNoDeviceTrusted(t *testing.T) {
	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	id, _ := userWithApp(t, client, "taylor@example.test")
	trusted := browser(client, "Browser 1")
	passwordStep(t, trusted, "taylor@example.test")
	answerTrusting(trusted, "totp", code(client, 0))
	client.Travel(30 * time.Second)
	b := browser(client, "Browser 2")
	passwordStep(t, b, "taylor@example.test")

	// The password is reset elsewhere just as the sign in is recorded,
	// which stopped trusting every device before this one was.
	keyring.OnSignInRecordedForTest(t.Cleanup, func(ctx context.Context) {
		changed := "$2y$04$changedchangedchangedchangedchangedchangedchangedcha"
		if _, err := db.Table("users").Where("id", "=", id).Update(ctx, db.Values{"password": changed}); err != nil {
			t.Error(err)
		}
	})
	b.PostJSON("/login/challenge/totp", map[string]any{"code": code(client, 0), "trust": true}).
		AssertUnprocessable().
		AssertJSONPath("errors.email.0", "These credentials do not match our records.")

	for device, until := range trustedUntil(t, client) {
		if until != nil {
			t.Errorf("device %s is still trusted until %v", device, until)
		}
	}
	if signedIn(t, b) {
		t.Error("the sign in ended by the change is signed in")
	}
}

func TestALaterSignInOnATrustedDeviceStillAsksForTheCodeAndKeepsItsTrust(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	answerTrusting(b, "totp", code(client, 0))
	first := trustedFrom(client)
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	client.Travel(time.Hour)

	// Keyring's own policy gives a trusted device no discount: the PHP
	// package's lets an application's own read it.
	passwordStep(t, b, "taylor@example.test")
	answer(b, "totp", code(client, 0)).AssertOK()

	device := deviceOn(t, client, "Browser 1")
	if until := trustedUntil(t, client)[device]; until == nil || !until.Equal(first) {
		t.Errorf("after a sign in that didn't ask, the device is trusted until %v, want %v still", until, first)
	}

	// Asked again, the trust runs from now.
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	client.Travel(time.Hour)
	passwordStep(t, b, "taylor@example.test")
	answerTrusting(b, "totp", code(client, 0))

	if until := trustedUntil(t, client)[device]; until == nil || !until.Equal(trustedFrom(client)) {
		t.Errorf("asked again, the device is trusted until %v, want %v", until, trustedFrom(client))
	}
}

func TestACopyOfTheDeviceCookieFromBeforeTheTrustIsntTrusted(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	createUser(t, client, "other@example.test")
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	// The browser's device cookie, as someone copied it before the owner
	// trusted the device.
	set, _ := deviceCookie(t, client, signIn(b, "other@example.test", password).AssertOK())
	copied := copyOf(t, client, set, "Browser 2")
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()

	passwordStep(t, b, "taylor@example.test")
	answerTrusting(b, "totp", code(client, 0))
	var trusted string
	for _, listed := range listedDevices(t, b) {
		if listed["current"] == true {
			trusted, _ = listed["id"].(string)
		}
	}
	client.Travel(30 * time.Second)

	// The copy is a browser the account hasn't used, and nothing it proves
	// with a password alone or a code without trust trusts it.
	passwordStep(t, copied, "taylor@example.test")
	answer(copied, "totp", code(client, 0)).AssertOK()

	until := trustedUntil(t, client)
	var others int
	for device, at := range until {
		if device == trusted {
			continue
		}
		others++
		if at != nil {
			t.Errorf("device %s is trusted until %v, from a copy of the cookie", device, at)
		}
	}
	// The other account's device, and the copy's own.
	if others != 2 {
		t.Errorf("there are %d other devices, want the other account's and the copy's", others)
	}
	if until[trusted] == nil {
		t.Error("the owner's own device is no longer trusted")
	}
	for _, listed := range listedDevices(t, copied) {
		if listed["current"] == true && (listed["trusted"] != false || listed["id"] == trusted) {
			t.Errorf("the copy is listed as %v", listed)
		}
	}
}

func TestASecondFactorGivesAKnownDeviceANewTokenSoACopyOfTheOldOneIsAnotherDevice(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	userWithApp(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")
	passwordStep(t, b, "taylor@example.test")
	// The browser's device cookie, as someone copied it once the owner had
	// used the device.
	set, _ := deviceCookie(t, client, answer(b, "totp", code(client, 0)).AssertOK())
	copied := copyOf(t, client, set, "Browser 2")
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	client.Travel(30 * time.Second)

	// The owner signs in on the same device again, proving the code.
	passwordStep(t, b, "taylor@example.test")
	answerTrusting(b, "totp", code(client, 0))
	if rows := deviceRows(t, client); len(rows) != 1 {
		t.Fatalf("there are %d devices, want the owner's one", len(rows))
	}
	client.Travel(30 * time.Second)

	// The copy's token finds nothing now: it signs in as a device of its own.
	passwordStep(t, copied, "taylor@example.test")
	answer(copied, "totp", code(client, 0)).AssertOK()
	if rows := deviceRows(t, client); len(rows) != 2 {
		t.Errorf("there are %d devices, want the owner's and the copy's", len(rows))
	}
}
