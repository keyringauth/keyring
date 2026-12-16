package keyring_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

func withDevices(cfg *keyring.Config) {
	cfg.Features.Devices = true
}

// deviceRow is a keyring_devices row as a test reads it.
type deviceRow struct {
	ID          string     `db:"id"`
	Type        string     `db:"authenticatable_type"`
	Owner       int64      `db:"authenticatable_id"`
	TokenHash   string     `db:"token_hash"`
	Name        *string    `db:"name"`
	UserAgent   *string    `db:"user_agent"`
	IP          *string    `db:"ip"`
	FirstSeenAt *time.Time `db:"first_seen_at"`
	LastSeenAt  *time.Time `db:"last_seen_at"`
	CreatedAt   *time.Time `db:"created_at"`
}

func deviceRows(t testing.TB, client *laraveltest.Client) []deviceRow {
	t.Helper()

	rows, err := db.Select[deviceRow](client.Context(), `select id, authenticatable_type, authenticatable_id, token_hash, name,
		user_agent, ip, first_seen_at, last_seen_at, created_at from keyring_devices order by created_at, id`)
	if err != nil {
		t.Fatal(err)
	}

	return rows
}

// deviceCookie is the device cookie a response set, and the token in it.
func deviceCookie(t testing.TB, client *laraveltest.Client, res *webtest.Response) (*http.Cookie, string) {
	t.Helper()

	// The response decrypts it as the browser sent it back.
	set := res.Cookie("known_device")
	if set == nil {
		return nil, ""
	}

	return set, set.Value
}

func TestASignInGivesTheBrowserADeviceCookieAsThePHPPackageSetsIt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")

	res := signIn(browser(client, "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0"), "taylor@example.test", password).AssertOK()

	set, token := deviceCookie(t, client, res)
	if set == nil {
		t.Fatal("the sign in set no device cookie")
	}
	if !set.HttpOnly || set.SameSite != http.SameSiteLaxMode || set.Path != "/" || set.MaxAge != 400*24*60*60 {
		t.Errorf("the device cookie is %v, want HttpOnly, SameSite=Lax, Path=/ for 400 days", set)
	}
	if len(token) != 40 {
		t.Errorf("the device token is %q, want 40 characters", token)
	}

	rows := deviceRows(t, client)
	if len(rows) != 1 {
		t.Fatalf("there are %d devices, want 1", len(rows))
	}
	device := rows[0]
	// Kept as its SHA-256, never as it is.
	sum := sha256.Sum256([]byte(token))
	if device.TokenHash != hex.EncodeToString(sum[:]) {
		t.Errorf("the device keeps %q, want the token's SHA-256", device.TokenHash)
	}
	if len(device.ID) != 26 || device.ID != toLower(device.ID) {
		t.Errorf("the device's ID is %q, want a lowercase ULID", device.ID)
	}
	if device.Type != `App\Models\User` || device.Owner != id || device.Name == nil || *device.Name != "Firefox on Linux" || device.IP == nil {
		t.Errorf("the device is %v", device)
	}
	now := client.Now().UTC().Truncate(time.Second)
	if !device.FirstSeenAt.Equal(now) || !device.LastSeenAt.Equal(now) || !device.CreatedAt.Equal(now) {
		t.Errorf("the device was first seen %v, last seen %v and created %v, want %v", device.FirstSeenAt, device.LastSeenAt, device.CreatedAt, now)
	}

	if got := sessionRows(t, client)[0].DeviceID; got == nil || *got != device.ID {
		t.Errorf("the session is on the device %v, want %s", got, device.ID)
	}
}

func toLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}

	return string(b)
}

func TestSigningInAgainFromTheBrowserIsTheSameDevice(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	again := signIn(b, "taylor@example.test", password).AssertOK()

	// A password alone proves no second factor, so the token stays.
	if set, _ := deviceCookie(t, client, again); set != nil {
		t.Error("signing in again gave the browser a new token")
	}
	devices := deviceRows(t, client)
	if len(devices) != 1 {
		t.Fatalf("there are %d devices, want 1", len(devices))
	}
	for _, row := range sessionRows(t, client) {
		if row.DeviceID == nil || *row.DeviceID != devices[0].ID {
			t.Errorf("a session is on the device %v, want %s", row.DeviceID, devices[0].ID)
		}
	}
	b.GetJSON("/user/sessions").AssertJSONPath("sessions.0.device", devices[0].ID)
}

func TestAnotherBrowserIsAnotherDevice(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()
	signIn(browser(client, "Browser 2"), "taylor@example.test", password).AssertOK()

	if devices := deviceRows(t, client); len(devices) != 2 {
		t.Errorf("there are %d devices, want 2", len(devices))
	}
}

func TestEveryoneOnTheBrowserMovesToANewTokenTogether(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	taylor := createUser(t, client, "taylor@example.test")
	other := createUser(t, client, "other@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	// The other account's device gets a token of its own making, never the
	// one the browser sent, and Taylor's moves to it.
	signIn(b, "other@example.test", password).AssertOK()
	b.PostJSON("/logout", map[string]any{}).AssertNoContent()
	signIn(b, "taylor@example.test", password).AssertOK()

	// By their owners: two devices made in one second needn't sort by ID
	// in the order they were made.
	devices := deviceRows(t, client)
	hashes := map[int64]string{}
	for _, device := range devices {
		hashes[device.Owner] = device.TokenHash
	}
	if len(devices) != 2 || hashes[taylor] == "" || hashes[other] == "" {
		t.Fatalf("the devices are %v, want Taylor's and the other's", devices)
	}
	if hashes[taylor] != hashes[other] {
		t.Error("the two accounts' devices are on different tokens")
	}
}

func TestANewDevicePastTheLimitTakesThePlaceOfTheOldest(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Devices.Limit = 2
	}))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	oldest := signedInBrowser(t, client, "Browser 1")
	forgotten := deviceRows(t, client)[0].ID
	client.Travel(time.Minute)
	middle := signedInBrowser(t, client, "Browser 2")
	client.Travel(time.Minute)
	signedInBrowser(t, client, "Browser 3")

	devices := deviceRows(t, client)
	if len(devices) != 2 {
		t.Fatalf("there are %d devices, want 2", len(devices))
	}
	for _, device := range devices {
		if device.ID == forgotten {
			t.Error("the oldest device is still there")
		}
	}

	reason, err := db.Table("keyring_sessions").Where("device_id", "=", forgotten).Value[string](client.Context(), "end_reason")
	if err != nil || reason != "device_limit" {
		t.Errorf("the oldest device's session ended as %q (%v), want device_limit", reason, err)
	}
	if signedIn(t, oldest) {
		t.Error("the oldest device's browser is still signed in")
	}
	if !signedIn(t, middle) {
		t.Error("another device's browser was signed out")
	}
}

func TestWithDevicesOffTheBrowserIsGivenProofOfItsSignIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")

	res := signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	if set, _ := deviceCookie(t, client, res); set != nil {
		t.Error("the browser got a device cookie with devices off")
	}
	if devices := deviceRows(t, client); len(devices) != 0 {
		t.Errorf("there are %d devices with devices off", len(devices))
	}
	if device := sessionRows(t, client)[0].DeviceID; device != nil {
		t.Errorf("the session is on the device %s with devices off", *device)
	}

	set := res.Cookie("known_browser")
	if set == nil || !set.HttpOnly {
		t.Fatalf("the browser was given %v, want an HttpOnly known_browser cookie", set)
	}
	proof, err := crypt.DecryptString(client.Context(), set.Value)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(proof), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["account"] != `user:App\Models\User:`+itoa(id) || decoded["at"] != float64(client.Now().Unix()) {
		t.Errorf("the proof is %v", decoded)
	}
}

func TestADescriberThatPanicsNamesNothingAndIsReported(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
		cfg.Devices.Describe = func(string) string { panic("no parser") }
	}))
	createUser(t, client, "taylor@example.test")
	b := browser(client, "Browser 1")

	signIn(b, "taylor@example.test", password).AssertOK()
	b.GetJSON("/user/sessions").AssertOK().AssertJSONPath("sessions.0.name", nil)

	client.AssertReported(keyring.ErrDescribePanickedForTest)
}

func TestADescribersNameIsMadeValidBeforeItsCut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(func(cfg *keyring.Config) {
		cfg.Features.Devices = true
		cfg.Devices.Describe = func(string) string { return "ab\xffcd" }
	}))
	createUser(t, client, "taylor@example.test")

	signIn(browser(client, "Browser 1"), "taylor@example.test", password).AssertOK()

	// As PHP's mb_substr() writes a byte that's no character.
	if rows := deviceRows(t, client); len(rows) != 1 || rows[0].Name == nil || *rows[0].Name != "ab?cd" {
		t.Errorf("the device is named %v, want %q", rows, "ab?cd")
	}
}
