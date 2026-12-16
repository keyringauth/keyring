package keyring_test

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// listedDevices are the devices GET /user/devices lists to the browser.
func listedDevices(t testing.TB, b *laraveltest.Client) []map[string]any {
	t.Helper()

	return b.GetJSON("/user/devices").AssertOK().JSON[map[string][]map[string]any]()["devices"]
}

// deviceOn is the ID of the device the browser with this user agent
// signed in on.
func deviceOn(t testing.TB, client *laraveltest.Client, agent string) string {
	t.Helper()

	for _, row := range deviceRows(t, client) {
		if row.UserAgent != nil && *row.UserAgent == agent {
			return row.ID
		}
	}
	t.Fatalf("no device was signed in on %s", agent)

	return ""
}

// revokedAt is when the device was signed out, or nil.
func revokedAt(t testing.TB, client *laraveltest.Client, id string) *time.Time {
	t.Helper()

	at, err := db.Table("keyring_devices").Where("id", "=", id).Value[*time.Time](client.Context(), "revoked_at")
	if err != nil {
		t.Fatal(err)
	}

	return at
}

// giveRememberToken gives the user a remember token, as a "remember me"
// sign in would have.
func giveRememberToken(t testing.TB, client *laraveltest.Client, id int64) {
	t.Helper()

	if _, err := db.Table("users").Where("id", "=", id).Update(client.Context(), db.Values{"remember_token": "the old token"}); err != nil {
		t.Fatal(err)
	}
}

var rfc3339 = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$`)

func TestTheDevicesListShowsEachDeviceWithItsSessions(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	firefox := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"
	first := signedInBrowser(t, client, firefox)
	client.Travel(time.Minute)
	signedInBrowser(t, client, "Browser 2")

	devices := listedDevices(t, first)

	if len(devices) != 2 {
		t.Fatalf("%d devices are listed, want 2", len(devices))
	}
	// Most recently seen first.
	other, mine := devices[0], devices[1]
	if mine["id"] != deviceOn(t, client, firefox) || other["id"] != deviceOn(t, client, "Browser 2") {
		t.Fatalf("the devices are listed as %v, want the one seen last first", devices)
	}
	seen := client.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04:05") + "+00:00"
	want := map[string]any{
		"id": mine["id"], "name": "Firefox on Windows", "description": "Firefox on Windows", "ip": "192.0.2.1",
		"location": nil, "lastActiveAt": seen, "trusted": false, "current": true, "sessions": float64(1),
	}
	for key, value := range want {
		if mine[key] != value {
			t.Errorf("this browser's device has %s %v, want %v", key, mine[key], value)
		}
	}
	if len(mine) != len(want) {
		t.Errorf("this browser's device is listed as %v, want only %v", mine, want)
	}
	// A user agent Keyring can't name has no name.
	if other["name"] != nil || other["description"] != "Unknown device" || other["current"] != false || !rfc3339.MatchString(other["lastActiveAt"].(string)) {
		t.Errorf("the other device is listed as %v", other)
	}

	// The keys in the PHP package's order.
	body := string(first.GetJSON("/user/devices").Body)
	if !strings.HasPrefix(body, `{"devices":[{"id":"`) || !strings.Contains(body, `"name":null,"description":"Unknown device","ip":"192.0.2.1","location":null,"lastActiveAt":"`) ||
		!strings.Contains(body, `","trusted":false,"current":false,"sessions":1}`) {
		t.Errorf("the devices list is %s", body)
	}
}

func TestTheDevicesListCountsOnlyTheSessionsStillOpenOnEach(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	first := browser(client, "Browser 1")
	res := signIn(first, "taylor@example.test", password).AssertOK()
	// Another browser holding the same device cookie is the same device.
	set, _ := deviceCookie(t, client, res)
	signIn(copyOf(t, client, set, "Browser 1"), "taylor@example.test", password).AssertOK()
	signedInBrowser(t, client, "Browser 2")
	if _, err := db.Table("keyring_sessions").Where("id", "=", recordOn(t, client, "Browser 2")).
		Update(client.Context(), db.Values{"revoked_at": client.Now().Unix(), "end_reason": "revoked"}); err != nil {
		t.Fatal(err)
	}

	sessions := map[any]any{}
	for _, device := range listedDevices(t, first) {
		sessions[device["id"]] = device["sessions"]
	}

	if len(sessions) != 2 || sessions[deviceOn(t, client, "Browser 1")] != float64(2) || sessions[deviceOn(t, client, "Browser 2")] != float64(0) {
		t.Errorf("the devices have %v sessions, want two on the first and none on the second", sessions)
	}
}

func TestTheDevicesListLeavesOutDevicesSignedOutAndOtherUsers(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	createUser(t, client, "other@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	signIn(browser(client, "Browser 3"), "other@example.test", password).AssertOK()
	if _, err := db.Table("keyring_devices").Where("id", "=", deviceOn(t, client, "Browser 2")).
		Update(client.Context(), db.Values{"revoked_at": client.Now().UTC().Truncate(time.Second)}); err != nil {
		t.Fatal(err)
	}

	devices := listedDevices(t, b)

	if len(devices) != 1 || devices[0]["id"] != deviceOn(t, client, "Browser 1") {
		t.Errorf("the list is %v, want this browser's device alone", devices)
	}
}

func TestADeviceIsTrustedUntilItsTrustRunsOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	for name, test := range map[string]struct {
		until time.Duration
		want  bool
	}{"still to come": {time.Hour, true}, "now": {0, false}, "gone": {-time.Hour, false}} {
		until := client.Now().UTC().Truncate(time.Second).Add(test.until)
		if _, err := db.Table("keyring_devices").Update(client.Context(), db.Values{"trusted_until": until}); err != nil {
			t.Fatal(err)
		}

		if trusted := listedDevices(t, b)[0]["trusted"]; trusted != test.want {
			t.Errorf("trusted until %s, the device is listed as trusted %v, want %v", name, trusted, test.want)
		}
	}
}

func TestADevicesLocationIsListedAndNamesThePlaceItWasNear(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	for location, want := range map[string]string{
		`{"city":"Manchester","region":"England","country":"GB"}`: "Unknown device near Manchester",
		`{"city":null,"region":"England","country":"GB"}`:         "Unknown device near England",
		`{"country":"GB"}`:           "Unknown device near GB",
		`{"city":"","country":"GB"}`: "Unknown device",
		`{"city":"0"}`:               "Unknown device",
		`{"latitude":53.5}`:          "Unknown device",
	} {
		if _, err := db.Table("keyring_devices").Update(client.Context(), db.Values{"location": location}); err != nil {
			t.Fatal(err)
		}

		device := listedDevices(t, b)[0]
		if device["description"] != want {
			t.Errorf("at %s the device is described as %q, want %q", location, device["description"], want)
		}
		if listed, ok := device["location"].(map[string]any); !ok || len(listed) == 0 {
			t.Errorf("at %s the location is listed as %v", location, device["location"])
		}
	}
}

func TestAGuestIsToldToSignInForTheDevicesList(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))

	browser(client, "Browser 1").GetJSON("/user/devices").
		AssertUnauthorized().
		AssertExactJSON(map[string]any{"message": "Unauthenticated."})
}

func TestWithDevicesOffThereAreNoDeviceRoutes(t *testing.T) {
	parallel(t)

	client := newApp(t, quick())
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.GetJSON("/user/devices").AssertNotFound()
	b.DeleteJSON("/user/devices").AssertNotFound()
	b.DeleteJSON("/user/devices/01aaaaaaaaaaaaaaaaaaaaaaaa").AssertNotFound()
	if !signedIn(t, b) {
		t.Error("the browser was signed out")
	}
}

func TestSigningOutAnotherDeviceEndsItsSessionsAlone(t *testing.T) {
	parallel(t)

	var announced []keyring.RegisteredSessionEnded
	client := newApp(t, quick(withDevices), announcements(&announced))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	mine := signedInBrowser(t, client, "Browser 1")
	theirs := signedInBrowser(t, client, "Browser 2")
	other := deviceOn(t, client, "Browser 2")
	giveRememberToken(t, client, id)
	trusted := client.Now().UTC().Add(time.Hour).Truncate(time.Second)
	if _, err := db.Table("keyring_devices").Update(client.Context(), db.Values{"trusted_until": trusted}); err != nil {
		t.Fatal(err)
	}
	client.Travel(time.Minute)

	mine.DeleteJSON("/user/devices/" + other).AssertOK().AssertExactJSON(map[string]any{
		"status":  "device-revoked",
		"message": "That device has been signed out.",
	})

	// So no "remember me" cookie brings a session on it back.
	if token := rememberToken(t, client, id); token == "the old token" || len(token) != 60 {
		t.Errorf("the remember token is %q, want a new one", token)
	}
	assertSignedOut(t, theirs.GetJSON("/user/sessions"))
	if !signedIn(t, mine) {
		t.Error("this browser was signed out")
	}
	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 2")); reason != "device_revoked" {
		t.Errorf("the other device's session ended for %q, want device_revoked", reason)
	}
	if len(announced) != 1 || announced[0].Reason != "device_revoked" {
		t.Errorf("signing the device out announced %+v", announced)
	}

	type device struct {
		ID           string     `db:"id"`
		TrustedUntil *time.Time `db:"trusted_until"`
		RevokedAt    *time.Time `db:"revoked_at"`
		UpdatedAt    time.Time  `db:"updated_at"`
	}
	devices, err := db.Select[device](client.Context(), "select id, trusted_until, revoked_at, updated_at from keyring_devices")
	if err != nil {
		t.Fatal(err)
	}
	now := client.Now().UTC().Truncate(time.Second)
	for _, d := range devices {
		if d.ID == other && (d.RevokedAt == nil || !d.RevokedAt.Equal(now) || d.TrustedUntil != nil || !d.UpdatedAt.Equal(now)) {
			t.Errorf("the device signed out is %+v, want signed out and untrusted now", d)
		}
		if d.ID != other && (d.RevokedAt != nil || d.TrustedUntil == nil) {
			t.Errorf("this browser's device is %+v, want it left as it was", d)
		}
	}

	revoked := loggedOf(t, client, "device_revoked")
	if len(revoked) != 1 || *revoked[0].AuthenticatableID != id || text(revoked[0].DeviceID) != other ||
		revoked[0].Severity != "info" || text(revoked[0].Meta) != `{"device":"Unknown device"}` {
		t.Errorf("signing the device out was logged as %+v", revoked)
	}

	// Gone from the list, and not there to sign out again.
	if devices := listedDevices(t, mine); len(devices) != 1 || devices[0]["id"] == other {
		t.Errorf("the list is %v, want this browser's device alone", devices)
	}
	mine.DeleteJSON("/user/devices/" + other).AssertNotFound()
}

func TestSigningOutThisDeviceSignsThisBrowserOut(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")
	mine := deviceOn(t, client, "Browser 1")

	b.DeleteJSON("/user/devices/" + mine).AssertOK().AssertExactJSON(map[string]any{
		"status":   "device-revoked",
		"message":  "That device has been signed out.",
		"page":     "login",
		"redirect": site("/login"),
	})

	if signedIn(t, b) {
		t.Error("the browser whose device was signed out is still signed in")
	}
	if !signedIn(t, other) {
		t.Error("another device was signed out")
	}
	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 1")); reason != "device_revoked" {
		t.Errorf("this session ended for %q, want device_revoked", reason)
	}
	// Signed out by signing the device out, which isn't a sign out of the
	// user's own.
	assertTypes(t, events(t, client), "signed_in", "new_device", "signed_in", "new_device", "device_revoked")
}

func TestSigningOutThisDeviceSendsABrowserToLogIn(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	b.WithHeader("Accept", "text/html").WithoutRedirects().Delete("/user/devices/"+deviceOn(t, client, "Browser 1")).
		AssertFound().
		AssertHeader("Location", site("/login")).
		AssertSessionHas("status", "device-revoked")
}

func TestSomeoneElsesDeviceAndOneThatDoesntExistAreA404OnRecord(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	stranger := createUser(t, client, "stranger@example.test")
	id := createUser(t, client, "taylor@example.test")
	theirs := browser(client, "Browser 1")
	signIn(theirs, "stranger@example.test", password).AssertOK()
	mine := signedInBrowser(t, client, "Browser 2")
	signedInBrowser(t, client, "Browser 3")
	revoked := deviceOn(t, client, "Browser 3")
	if _, err := db.Table("keyring_devices").Where("id", "=", revoked).Update(client.Context(), db.Values{"revoked_at": client.Now().UTC().Truncate(time.Second)}); err != nil {
		t.Fatal(err)
	}
	their := deviceOn(t, client, "Browser 1")
	long := strings.Repeat("x", 80)

	for _, asked := range []string{their, "01aaaaaaaaaaaaaaaaaaaaaaaa", revoked, long} {
		mine.DeleteJSON("/user/devices/" + asked).AssertNotFound()
	}

	if !signedIn(t, theirs) || revokedAt(t, client, their) != nil {
		t.Error("the stranger's device was signed out")
	}
	refused := loggedOf(t, client, "access_refused")
	if len(refused) != 4 {
		t.Fatalf("%d refusals were logged, want one for each device", len(refused))
	}
	for i, want := range []string{their, "01aaaaaaaaaaaaaaaaaaaaaaaa", revoked, strings.Repeat("x", 64)} {
		if *refused[i].AuthenticatableID != id || refused[i].Severity != "warning" ||
			!sameJSON(client.Context(), text(refused[i].Meta), `{"resource":"device","id":"`+want+`"}`) {
			t.Errorf("refusal %d was logged as %s", i, text(refused[i].Meta))
		}
	}
	for _, row := range events(t, client) {
		if *row.AuthenticatableID == stranger && row.Type != "signed_in" && row.Type != "new_device" {
			t.Errorf("the stranger's log has a %s", row.Type)
		}
	}
}

func TestSigningOutEveryOtherDeviceKeepsThisOne(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	mine := signedInBrowser(t, client, "Browser 1")
	theirs := signedInBrowser(t, client, "Browser 2")
	record := recordOn(t, client, "Browser 1")

	mine.DeleteJSON("/user/devices").AssertOK().AssertExactJSON(map[string]any{
		"status":  "sessions-revoked",
		"message": "You've been signed out everywhere else.",
	})

	assertSignedOut(t, theirs.GetJSON("/user/sessions"))
	if !signedIn(t, mine) {
		t.Error("this browser was signed out")
	}
	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 2")); reason != "signed_out_everywhere" {
		t.Errorf("the other session ended for %q, want signed_out_everywhere", reason)
	}
	// This session moved on to a new record, as signing out everywhere
	// else from the sessions list moves it.
	if open := openRecords(t, client); len(open) != 1 || open[0] == record {
		t.Errorf("the open records are %v, want one new one", open)
	}
	if revoked := loggedOf(t, client, "sessions_revoked"); len(revoked) != 1 || text(revoked[0].Meta) != `{"count":1}` {
		t.Errorf("signing out everywhere else was logged as %+v", revoked)
	}
}

func TestSigningDevicesOutNeedsAFreshVerificationButListingThemDoesnt(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")
	device := deviceOn(t, client, "Browser 2")
	client.Travel(16 * time.Minute)

	assertConfirmRequired(t, b.DeleteJSON("/user/devices/"+device))
	assertConfirmRequired(t, b.DeleteJSON("/user/devices"))
	listedDevices(t, b)

	if revokedAt(t, client, device) != nil || !signedIn(t, other) {
		t.Error("a stale session signed a device out")
	}
	if refused := loggedOf(t, client, "access_refused"); len(refused) != 0 {
		t.Errorf("refusals were logged before a confirm: %+v", refused)
	}
}

func TestSigningOutEveryOtherDeviceIsLimitedWithSigningOutEverywhereElse(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	client.FreezeSecond()
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	// The sessions list and the devices list share the six.
	for i := range 3 {
		b.DeleteJSON("/user/sessions").AssertOK()
		b.DeleteJSON("/user/devices").AssertOK().
			AssertHeader("X-RateLimit-Limit", "6").
			AssertHeader("X-RateLimit-Remaining", itoa(int64(4-2*i)))
	}

	b.DeleteJSON("/user/devices").AssertStatus(429).AssertExactJSON(map[string]any{"message": "Too Many Attempts.", "reason": "throttled"})
	b.DeleteJSON("/user/sessions").AssertStatus(429)

	// Logged once for each route, as the PHP package logs it.
	limited := loggedOf(t, client, "rate_limited")
	if len(limited) != 2 || *limited[0].AuthenticatableID != id ||
		!sameJSON(client.Context(), text(limited[0].Meta), `{"limiter":"keyring-session-changes","route":"keyring.devices.destroy-others","retry_after":60}`) ||
		!sameJSON(client.Context(), text(limited[1].Meta), `{"limiter":"keyring-session-changes","route":"keyring.sessions.destroy-others","retry_after":60}`) {
		t.Errorf("the refusals were logged as %+v", limited)
	}
}

func TestSigningOneDeviceOutIsntLimitedAsSigningOutEverywhereElseIs(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, func(cfg *keyring.Config) {
		cfg.Limits.SessionChanges = 1
	}))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	b.DeleteJSON("/user/devices").AssertOK()
	b.DeleteJSON("/user/devices").AssertStatus(429)
	signedInBrowser(t, client, "Browser 2")

	b.DeleteJSON("/user/devices/" + deviceOn(t, client, "Browser 2")).AssertOK()
}

func TestSigningOutEveryOtherDeviceWaitsForTheSessionLock(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")
	holdSessionLock(t, client, sessionIDAt(t, b.GetJSON("/user/sessions").AssertOK()))

	assertWaitedForTheSessionLock(t, func() *webtest.Response { return b.DeleteJSON("/user/devices") })
	if !signedIn(t, other) {
		t.Error("the other browser was signed out without the lock")
	}
}

func TestSigningOneDeviceOutDoesntWaitForTheSessionLock(t *testing.T) {
	keyring.WaitForSessionForTest(t.Cleanup, 300*time.Millisecond)
	client := newApp(t, quick(withDevices))
	createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	holdSessionLock(t, client, sessionIDAt(t, b.GetJSON("/user/sessions").AssertOK()))

	b.DeleteJSON("/user/devices/" + deviceOn(t, client, "Browser 2")).AssertOK()
}

func TestAFailedSignOutOfADeviceStillGivesANewRememberToken(t *testing.T) {
	var reported []error
	client := newApp(t, quick(withDevices), reportsInto(&reported), withDDL)
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")
	signedInBrowser(t, client, "Browser 2")
	other := deviceOn(t, client, "Browser 2")
	giveRememberToken(t, client, id)
	refuseEnding(t, client, "new.end_reason = 'device_revoked'")

	b.DeleteJSON("/user/devices/" + other).AssertStatus(500)

	if token := rememberToken(t, client, id); token == "the old token" || len(token) != 60 {
		t.Errorf("the remember token is %q, want a new one", token)
	}
	if revokedAt(t, client, other) == nil {
		t.Error("the device wasn't marked signed out")
	}
	if revoked := loggedOf(t, client, "device_revoked"); len(revoked) != 0 {
		t.Errorf("a device whose sessions didn't end was logged as signed out: %+v", revoked)
	}
}

func TestAReportedDeviceEndsItsSessionsAsReported(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices))
	id := createUser(t, client, "taylor@example.test")
	signedInBrowser(t, client, "Browser 1")
	device := deviceOn(t, client, "Browser 1")
	giveRememberToken(t, client, id)
	token := "the old token"

	if err := keyring.RevokeDeviceForTest(client.Context(), &user{ID: id, RememberToken: &token}, id, device, true); err != nil {
		t.Fatal(err)
	}

	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 1")); reason != "device_reported" {
		t.Errorf("the session ended for %q, want device_reported", reason)
	}
	if rememberToken(t, client, id) == "the old token" {
		t.Error("the remember token wasn't changed")
	}
	reported := loggedOf(t, client, "device_reported")
	if len(reported) != 1 || text(reported[0].DeviceID) != device || reported[0].Severity != "warning" ||
		text(reported[0].Meta) != `{"device":"Unknown device"}` {
		t.Errorf("the report was logged as %+v", reported)
	}
}

func TestADeviceWhoseOwnerCantBeLoadedStillHasItsSessionsEnded(t *testing.T) {
	var dispatched []keyring.DeviceRevoked[user]
	var mu sync.Mutex
	client := newApp(t, quick(withDevices), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.DeviceRevoked[user]) error {
			mu.Lock()
			defer mu.Unlock()
			dispatched = append(dispatched, e)

			return nil
		}))
	}))
	id := createUser(t, client, "taylor@example.test")
	signedInBrowser(t, client, "Browser 1")
	device := deviceOn(t, client, "Browser 1")
	giveRememberToken(t, client, id)

	if err := keyring.RevokeDeviceForTest[user](client.Context(), nil, id, device, true); err != nil {
		t.Fatal(err)
	}

	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 1")); reason != "device_reported" {
		t.Errorf("the session ended for %q, want device_reported", reason)
	}
	if revokedAt(t, client, device) == nil {
		t.Error("the device wasn't marked signed out")
	}
	if rememberToken(t, client, id) != "the old token" || len(dispatched) != 0 {
		t.Errorf("without its owner, the token changed or %+v was dispatched", dispatched)
	}
}

func TestDeviceRevokedNamesTheDeviceAndWhereItWas(t *testing.T) {
	parallel(t)

	var dispatched []keyring.DeviceRevoked[user]
	client := newApp(t, quick(withDevices), laraveltest.OptionFunc(func(_ testing.TB, options *laravel.Options) {
		options.Listeners = append(options.Listeners, laravel.Listen(func(_ context.Context, e keyring.DeviceRevoked[user]) error {
			dispatched = append(dispatched, e)

			return nil
		}))
	}))
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/128.0")
	signedInBrowser(t, client, "Browser 2")
	device := deviceOn(t, client, "Browser 2")
	if _, err := db.Table("keyring_devices").Where("id", "=", device).Update(client.Context(), db.Values{
		"name": "Safari on iPhone", "location": `{"city":"Manchester","country":"GB"}`,
	}); err != nil {
		t.Fatal(err)
	}

	b.DeleteJSON("/user/devices/" + device).AssertOK()

	if len(dispatched) != 1 || dispatched[0].User.ID != id || dispatched[0].Reported || dispatched[0].Device.ID != device ||
		text(dispatched[0].Device.Name) != "Safari on iPhone" || dispatched[0].Device.Location["city"] != "Manchester" ||
		dispatched[0].Device.Description() != "Safari on iPhone near Manchester" {
		t.Errorf("DeviceRevoked was dispatched as %+v", dispatched)
	}
	if revoked := loggedOf(t, client, "device_revoked"); len(revoked) != 1 || text(revoked[0].Meta) != `{"device":"Safari on iPhone near Manchester"}` {
		t.Errorf("signing the device out was logged as %+v", revoked)
	}
}
