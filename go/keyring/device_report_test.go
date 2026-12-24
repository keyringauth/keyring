package keyring_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"
	"go.laravel.com/webtest"

	keyring "keyringauth.com/go"
)

// linkIn is the path and query of the "this wasn't me" link in the last of
// these emails.
func linkIn(t testing.TB, sent []*mail.Email) string {
	t.Helper()

	if len(sent) == 0 {
		t.Fatal("no email was sent")
	}
	text := sent[len(sent)-1].Text
	at := strings.Index(text, "This wasn't me: ")
	if at < 0 {
		t.Fatalf("the email has no link: %q", text)
	}
	link, _, _ := strings.Cut(text[at+len("This wasn't me: "):], "\n")
	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}

	return parsed.EscapedPath() + "?" + parsed.RawQuery
}

// reported is an application where taylor@example.test signed in on
// Browser 1, the browser, and the "this wasn't me" link its email carries.
func reported(t testing.TB, configure ...func(cfg *keyring.Config)) (*laraveltest.Client, int64, *laraveltest.Client, string) {
	t.Helper()

	client := newApp(t, quick(append([]func(cfg *keyring.Config){withDevices}, configure...)...))
	client.FreezeSecond()
	fake := mailtest.New(client)
	id := createUser(t, client, "taylor@example.test")
	b := signedInBrowser(t, client, "Browser 1")

	return client, id, b, linkIn(t, queuedTo(fake, "taylor@example.test"))
}

// parts are the link's path, expires and signature, as its page posts them.
func parts(t testing.TB, link string) (string, string, string) {
	t.Helper()

	parsed, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}

	return parsed.Path, parsed.Query().Get("expires"), parsed.Query().Get("signature")
}

// press posts the link's expires and signature to its path, as its page's
// button does.
func press(b *laraveltest.Client, path, expires, signature string) *webtest.Response {
	return b.PostJSON(path, map[string]any{"expires": expires, "signature": signature})
}

func TestTheLinkOpensAPageThatChangesNothing(t *testing.T) {
	parallel(t)

	client, _, b, link := reported(t)
	path, expires, signature := parts(t, link)

	browser(client, "Mail scanner").GetJSON(link).AssertOK().AssertExactJSON(map[string]any{
		"page": "device-report",
		"props": map[string]any{
			"device": "Unknown device", "url": path, "expires": expires, "signature": signature,
		},
	})

	if !signedIn(t, b) || revokedAt(t, client, deviceOn(t, client, "Browser 1")) != nil {
		t.Error("opening the link signed the device out")
	}
	if got := len(loggedOf(t, client, "device_reported")); got != 0 {
		t.Errorf("%d reports were logged for opening the page", got)
	}
}

func TestTheLinksPageSendsNoRefererToAnyoneAndItsButtonsAnswerDoes(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t)
	path, expires, signature := parts(t, link)

	// Its URL carries the signature.
	browser(client, "Phone").GetJSON(link).AssertOK().AssertHeader("Referrer-Policy", "no-referrer")
	press(browser(client, "Phone"), path, expires, signature).AssertOK().AssertHeader("Referrer-Policy", "same-origin")
}

func TestTheButtonSignsTheDeviceOutAndSendsWhoeverPressedItToLogIn(t *testing.T) {
	parallel(t)

	client, id, b, link := reported(t)
	path, expires, signature := parts(t, link)
	device := deviceOn(t, client, "Browser 1")
	giveRememberToken(t, client, id)

	press(browser(client, "Phone"), path, expires, signature).AssertOK().AssertExactJSON(map[string]any{
		"status":   "device-reported",
		"message":  "We've signed that device out. We recommend changing your password now.",
		"page":     "login",
		"redirect": "http://example.com/login",
	})

	if signedIn(t, b) {
		t.Error("the reported device's browser is still signed in")
	}
	if revokedAt(t, client, device) == nil {
		t.Error("the device wasn't marked signed out")
	}
	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 1")); reason != "device_reported" {
		t.Errorf("its session ended for %q, want device_reported", reason)
	}
	if rememberToken(t, client, id) == "the old token" {
		t.Error("the remember token wasn't changed")
	}
	logged := loggedOf(t, client, "device_reported")
	if len(logged) != 1 || *logged[0].AuthenticatableID != id || text(logged[0].DeviceID) != device || text(logged[0].UserAgent) != "Phone" {
		t.Errorf("the report was logged as %+v", logged)
	}

	// A browser that doesn't ask for JSON is sent to log in with the
	// status flashed.
	again := browser(client, "Phone").WithHeader("Accept", "text/html").WithoutRedirects()
	again.Post(path, url.Values{"expires": {expires}, "signature": {signature}}).AssertRedirect("http://example.com/login")
}

func TestTheButtonsFieldsAreTrimmedAsLaravelTrimsThem(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t)
	path, expires, signature := parts(t, link)

	press(browser(client, "Phone"), path, " "+expires+"\n", "\u200b"+signature+" ").AssertOK().
		AssertJSONPath("status", "device-reported")
}

func TestAnInertiaAppLeavingTheLinksPageLoadsTheNextPageInFull(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t)
	path, expires, signature := parts(t, link)

	// Swapped into the app running in the link's page, the next page would
	// keep its no-referrer policy.
	phone := browser(client, "Phone")
	inertia := phone.WithHeader("Accept", "text/html").WithHeader("X-Inertia", "true").WithoutRedirects()
	res := inertia.Post(path, url.Values{"expires": {expires}, "signature": {signature}}).
		AssertStatus(409).
		AssertHeader("X-Inertia-Location", "http://example.com/login").
		AssertHeader("Referrer-Policy", "same-origin")
	if location := res.Header.Get("Location"); location != "" {
		t.Errorf("the 409 still redirects to %q", location)
	}

	// The status is flashed for the page it loads.
	phone.GetJSON("/login").AssertJSONPath("props.status", "We've signed that device out. We recommend changing your password now.")

	// Sent back to the page it came from, it stays a redirect.
	inertia.From("http://example.com/login").
		Post(path, url.Values{"expires": {expires}, "signature": {signature}}).
		AssertRedirect("http://example.com/login")
}

func TestPressingItAgainChangesNothingMore(t *testing.T) {
	parallel(t)

	client, id, _, link := reported(t)
	path, expires, signature := parts(t, link)
	press(browser(client, "Phone"), path, expires, signature).AssertOK()
	giveRememberToken(t, client, id)
	device := deviceOn(t, client, "Browser 1")
	revoked := revokedAt(t, client, device)
	client.Travel(time.Minute)

	press(browser(client, "Phone"), path, expires, signature).AssertOK().AssertJSONPath("status", "device-reported")

	if rememberToken(t, client, id) != "the old token" {
		t.Error("pressing again changed the remember token")
	}
	if at := revokedAt(t, client, device); at == nil || !at.Equal(*revoked) {
		t.Errorf("pressing again moved when the device was signed out to %v", at)
	}
	if got := len(loggedOf(t, client, "device_reported")); got != 1 {
		t.Errorf("%d reports were logged, want the first press's", got)
	}
}

func TestALinkToADeviceSignedOutSinceChangesNothing(t *testing.T) {
	parallel(t)

	client, id, b, link := reported(t)
	path, expires, signature := parts(t, link)
	device := deviceOn(t, client, "Browser 1")
	other := signedInBrowser(t, client, "Browser 2")
	other.DeleteJSON("/user/devices/" + device).AssertOK()
	giveRememberToken(t, client, id)

	press(browser(client, "Phone"), path, expires, signature).AssertOK()

	if token := rememberToken(t, client, id); token != "the old token" {
		t.Errorf("reporting a device already signed out changed the remember token to %q", token)
	}
	if got := len(loggedOf(t, client, "device_reported")); got != 0 {
		t.Errorf("reporting a device already signed out logged %d reports", got)
	}
	// Asked last: a browser signed out on its request empties its session
	// with auth.Logout, which changes the remember token.
	if signedIn(t, b) || !signedIn(t, other) {
		t.Error("the report reached another of the user's devices")
	}
}

func TestTheButtonWorksSignedInAsSomeoneElseAndLeavesThemSignedIn(t *testing.T) {
	parallel(t)

	client, _, b, link := reported(t)
	path, expires, signature := parts(t, link)
	createUser(t, client, "other@example.test")
	someone := browser(client, "Browser 2")
	signIn(someone, "other@example.test", password).AssertOK()
	theirs := deviceOn(t, client, "Browser 2")

	press(someone, path, expires, signature).AssertOK()

	if signedIn(t, b) {
		t.Error("the reported device is still signed in")
	}
	if !signedIn(t, someone) || revokedAt(t, client, theirs) != nil {
		t.Error("whoever pressed it was signed out")
	}
}

func TestALinkTamperedWithIsRefusedAndOnRecord(t *testing.T) {
	parallel(t)

	client, _, b, link := reported(t)
	path, expires, signature := parts(t, link)
	stranger := browser(client, "Phone")
	later := strconv.FormatInt(client.Now().Add(30*24*time.Hour).Unix(), 10)

	stranger.GetJSON(strings.Replace(link, "expires=", "expires=1", 1)).AssertForbidden().AssertJSONPath("message", "Invalid signature.")
	stranger.GetJSON(path + "?expires=" + expires).AssertForbidden()
	stranger.GetJSON(path).AssertForbidden()
	press(stranger, path, later, signature).AssertForbidden()
	press(stranger, path, expires, strings.Repeat("0", 64)).AssertForbidden()
	press(stranger, path, expires, "").AssertForbidden()

	if !signedIn(t, b) || revokedAt(t, client, deviceOn(t, client, "Browser 1")) != nil {
		t.Error("a link tampered with signed the device out")
	}
	refused := loggedOf(t, client, "link_refused")
	if len(refused) != 6 {
		t.Fatalf("%d refusals were logged, want 6", len(refused))
	}
	for i, row := range refused {
		link := "keyring.devices.report"
		if i >= 3 {
			link += ".store"
		}
		// A signed link says nothing of whose it was.
		if row.AuthenticatableID != nil || row.Severity != "warning" || text(row.Meta) != `{"link":"`+link+`","reason":"signature"}` {
			t.Errorf("refusal %d was logged as %+v, %s", i, row, text(row.Meta))
		}
	}
}

func TestTheSignatureInTheURLRatherThanTheBodyIsRefused(t *testing.T) {
	parallel(t)

	client, _, b, link := reported(t)
	path, expires, signature := parts(t, link)

	browser(client, "Phone").PostJSON(link, map[string]any{}).AssertForbidden()
	// Half in each is no better.
	browser(client, "Phone").PostJSON(path+"?signature="+signature, map[string]any{"expires": expires}).AssertForbidden()

	if !signedIn(t, b) {
		t.Error("a signature in the URL signed the device out")
	}
}

func TestALinkForOneDeviceDoesntWorkForAnother(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t)
	_, expires, signature := parts(t, link)
	createUser(t, client, "other@example.test")
	theirs := browser(client, "Browser 2")
	signIn(theirs, "other@example.test", password).AssertOK()
	other := "/devices/" + deviceOn(t, client, "Browser 2") + "/report"

	browser(client, "Phone").GetJSON(other + "?expires=" + expires + "&signature=" + signature).AssertForbidden()
	press(browser(client, "Phone"), other, expires, signature).AssertForbidden()

	if !signedIn(t, theirs) {
		t.Error("another device was signed out with this one's link")
	}
}

func TestTheLinkRunsOutAfterSevenDays(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t)
	path, expires, signature := parts(t, link)

	client.Travel(7 * 24 * time.Hour)
	browser(client, "Phone").GetJSON(link).AssertOK()

	client.Travel(time.Second)
	browser(client, "Phone").GetJSON(link).AssertForbidden()
	press(browser(client, "Phone"), path, expires, signature).AssertForbidden()

	if revokedAt(t, client, deviceOn(t, client, "Browser 1")) != nil {
		t.Error("a link that ran out signed the device out")
	}
	refused := loggedOf(t, client, "link_refused")
	if len(refused) != 2 || text(refused[0].Meta) != `{"link":"keyring.devices.report","reason":"expired"}` ||
		text(refused[1].Meta) != `{"link":"keyring.devices.report.store","reason":"expired"}` {
		t.Errorf("the refusals were logged as %+v", refused)
	}
}

func TestHowLongTheLinkWorksIsASetting(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t, func(cfg *keyring.Config) {
		cfg.Devices.ReportLinkFor = time.Hour
	})

	client.Travel(time.Hour + time.Second)

	browser(client, "Phone").GetJSON(link).AssertForbidden()
}

// phpKey is an application key, and phpLink a link Laravel signed with it
// for the device 01jaaaaaaaaaaaaaaaaaaaaaaa, worked out with PHP:
// hash_hmac('sha256', '/devices/01jaaaaaaaaaaaaaaaaaaaaaaa/report?expires=1767225600', $key).
const (
	phpKey  = "base64:a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s="
	phpLink = "/devices/01jaaaaaaaaaaaaaaaaaaaaaaa/report?expires=1767225600&signature=c1fb1be5850e83c3d1f392ac7f84e3c66b753b0a373997853731f0c2e694efc6"
)

// withPHPDevice is an application with phpKey as its key (or, with
// previous, as one of its previous keys), its clock before phpLink runs
// out, and the device phpLink names.
func withPHPDevice(t testing.TB, previous bool) *laraveltest.Client {
	t.Helper()

	env := map[string]string{"APP_KEY": phpKey}
	if previous {
		env = map[string]string{"APP_KEY": "base64:" + strings.Repeat("A", 43) + "=", "APP_PREVIOUS_KEYS": phpKey}
	}
	client := newApp(t, quick(withDevices), laraveltest.Env(env))
	client.TravelTo(time.Unix(1767225600, 0).Add(-time.Hour))
	id := createUser(t, client, "taylor@example.test")
	now := client.Now().UTC().Truncate(time.Second)
	if err := db.Table("keyring_devices").Insert(client.Context(), db.Values{
		"id": "01jaaaaaaaaaaaaaaaaaaaaaaa", "authenticatable_type": `App\Models\User`, "authenticatable_id": id,
		"token_hash": strings.Repeat("0", 64), "first_seen_at": now, "last_seen_at": now, "created_at": now, "updated_at": now,
	}); err != nil {
		t.Fatal(err)
	}

	return client
}

func TestALinkThePHPPackageSignedWorks(t *testing.T) {
	parallel(t)

	// Each on an application of its own, one after the other, as two
	// RefreshDatabase transactions on one PostgreSQL database would wait
	// for each other.
	for _, previous := range []bool{false, true} {
		t.Run("previous key "+strconv.FormatBool(previous), func(t *testing.T) {
			client := withPHPDevice(t, previous)
			path, expires, signature := parts(t, phpLink)

			browser(client, "Phone").GetJSON(phpLink).AssertOK()
			press(browser(client, "Phone"), path, expires, signature).AssertOK()

			if revokedAt(t, client, "01jaaaaaaaaaaaaaaaaaaaaaaa") == nil {
				t.Error("the PHP package's link didn't sign the device out")
			}
		})
	}
}

func TestALinkKeyringSignsIsLaravelsSignature(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t)
	unsigned, signature, _ := strings.Cut(link, "&signature=")

	mac := hmac.New(sha256.New, []byte(config.From(client.Context()).App.Key))
	mac.Write([]byte(unsigned))

	if want := hex.EncodeToString(mac.Sum(nil)); signature != want {
		t.Errorf("the link is signed %s, want Laravel's %s over %s", signature, want, unsigned)
	}
}

func TestALinkToADeviceThatIsntThereIsA404(t *testing.T) {
	parallel(t)

	client := withPHPDevice(t, false)
	if _, err := db.Table("keyring_devices").Delete(client.Context()); err != nil {
		t.Fatal(err)
	}
	path, expires, signature := parts(t, phpLink)

	browser(client, "Phone").GetJSON(phpLink).AssertNotFound()
	press(browser(client, "Phone"), path, expires, signature).AssertNotFound()
}

func TestTheLinksPagesAndButtonAreLimited(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t, func(cfg *keyring.Config) {
		cfg.Limits.Pages = 2
		cfg.Limits.GuestForms = 1
	})
	path, expires, signature := parts(t, link)
	stranger := browser(client, "Phone")

	// A refused signature is counted, as the PHP package's limiter runs
	// first, then turned away.
	stranger.GetJSON(link).AssertOK()
	stranger.GetJSON(path).AssertForbidden()
	stranger.GetJSON(link).AssertStatus(429).AssertHeader("Retry-After", "60")
	stranger.GetJSON(path).AssertStatus(429)

	// The button too.
	press(stranger, path, expires, strings.Repeat("0", 64)).AssertForbidden()
	press(stranger, path, expires, signature).AssertStatus(429)

	limited := loggedOf(t, client, "rate_limited")
	if len(limited) != 2 || !sameJSON(client.Context(), text(limited[0].Meta), `{"limiter":"keyring-pages","route":"keyring.devices.report","retry_after":60}`) ||
		!sameJSON(client.Context(), text(limited[1].Meta), `{"limiter":"keyring","route":"keyring.devices.report.store","retry_after":60}`) {
		t.Errorf("the limits were logged as %+v", limited)
	}

	// The button's limit is by the user once someone is signed in, so a
	// guest at the same address still has theirs.
	createUser(t, client, "other@example.test")
	someone := browser(client, "Browser 2")
	signIn(someone, "other@example.test", password).AssertOK()
	press(someone, path, expires, signature).AssertOK()
}

func TestTheButtonsLimitForAGuestIsItsOwn(t *testing.T) {
	parallel(t)

	client, _, _, link := reported(t, func(cfg *keyring.Config) {
		cfg.Limits.Forms = 1
		cfg.Limits.GuestForms = 0
	})
	path, expires, _ := parts(t, link)

	// No limit for a guest, whatever a signed-in user's is.
	stranger := browser(client, "Phone")
	for range 3 {
		press(stranger, path, expires, strings.Repeat("0", 64)).AssertForbidden()
	}

	// A signed-in user still has theirs.
	createUser(t, client, "other@example.test")
	someone := browser(client, "Browser 2")
	signIn(someone, "other@example.test", password).AssertOK()
	press(someone, path, expires, strings.Repeat("0", 64)).AssertForbidden()
	press(someone, path, expires, strings.Repeat("0", 64)).AssertStatus(429)
}

func TestWithDevicesOffTheLinkHasNoRoutes(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(), laraveltest.Env(map[string]string{"APP_KEY": phpKey}))
	client.TravelTo(time.Unix(1767225600, 0).Add(-time.Hour))
	path, expires, signature := parts(t, phpLink)

	browser(client, "Phone").GetJSON(phpLink).AssertNotFound()
	press(browser(client, "Phone"), path, expires, signature).AssertNotFound()
}

func TestPressingItAgainEndsTheSessionsAPressThatFailedLeftOpen(t *testing.T) {
	keyring.WaitForOwnerForTest(t.Cleanup, 100*time.Millisecond)
	client, id, b, link := reported(t)
	path, expires, signature := parts(t, link)
	device := deviceOn(t, client, "Browser 1")

	// Another change to Taylor's sessions holds their lock, so the device
	// is marked signed out but its sessions can't be ended.
	release, err := keyring.HoldOwnerForTest(client.Context(), &user{ID: id})
	if err != nil {
		t.Fatal(err)
	}
	press(browser(client, "Phone"), path, expires, signature).AssertStatus(500)
	release()
	if revokedAt(t, client, device) == nil || len(carriedOn(t, client)) != 1 {
		t.Fatal("the failed press didn't leave the device marked with its session open")
	}
	if got := len(loggedOf(t, client, "device_reported")); got != 0 {
		t.Fatalf("the failed press logged %d reports", got)
	}

	press(browser(client, "Phone"), path, expires, signature).AssertOK().AssertJSONPath("status", "device-reported")
	if open := carriedOn(t, client); len(open) != 0 {
		t.Errorf("the records %v are still open", open)
	}
	if signedIn(t, b) {
		t.Error("the reported device's browser is still signed in")
	}
	if reason := endReasonOf(t, client, recordOn(t, client, "Browser 1")); reason != "device_reported" {
		t.Errorf("its session ended for %q, want device_reported", reason)
	}
	// The report the failed press never got to say is said by the one that
	// ended the sessions, once.
	if got := len(loggedOf(t, client, "device_reported")); got != 1 {
		t.Errorf("%d reports were logged, want the retry's", got)
	}
	press(browser(client, "Phone"), path, expires, signature).AssertOK()
	if got := len(loggedOf(t, client, "device_reported")); got != 1 {
		t.Errorf("%d reports were logged after a third press, want 1", got)
	}
}
