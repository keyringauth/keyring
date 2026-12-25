package keyring_test

import (
	"context"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"go.laravel.com/laraveltest"
	"go.laravel.com/mail"
	"go.laravel.com/mailtest"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"
)

// Where the security emails say a request came from, as the PHP package's
// SecurityNotice::$location and place() have it: the town, region and
// country Devices.Locator gave, as a Location line after the device.

// gives is a locator that gives whatever it's told.
type gives keyring.Location

func (g gives) Locate(*web.Request) (keyring.Location, error) {
	return keyring.Location(g), nil
}

// locatedAt has Keyring place requests with the locator.
func locatedAt(locator keyring.LocatesIPs) func(cfg *keyring.Config) {
	return func(cfg *keyring.Config) { cfg.Devices.Locator = locator }
}

// fakeAt is a FakeLocator with the one location.
func fakeAt(t *testing.T, location keyring.Location) keyring.LocatesIPs {
	t.Helper()

	return mustFakeLocator(t)(keyring.NewFakeLocator(location))
}

// noticeOfNewSignIn signs in from a browser the account hasn't used, and
// gives back the new device notice that sends, and its email.
func noticeOfNewSignIn(t *testing.T, configure ...func(cfg *keyring.Config)) (keyring.SecurityNotice, *mail.Email, *laraveltest.Client) {
	t.Helper()
	var given keyring.SecurityNotice
	client := newApp(t, quick(append([]func(cfg *keyring.Config){withDevices, func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			given = notice

			return notice
		}
	}}, configure...)...))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	sent := queuedTo(fake, "taylor@example.test")
	if len(sent) != 1 || given.Type != "new_device" {
		t.Fatalf("%d emails, the notice %+v", len(sent), given)
	}

	return given, sent[0], client
}

func TestItSaysWhereASignInCameFromAsNearTheTownTheLocatorGave(t *testing.T) {
	parallel(t)

	notice, email, _ := noticeOfNewSignIn(t, locatedAt(fakeAt(t, keyring.Location{
		{Key: "city", Value: "Leeds"}, {Key: "region", Value: "England"}, {Key: "country", Value: "GB"},
		{Key: "latitude", Value: 53.8}, {Key: "longitude", Value: -1.55},
	})))

	if want := (keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "region", Value: "England"}, {Key: "country", Value: "GB"}}); !reflect.DeepEqual(notice.Location, want) {
		t.Errorf("the location is %+v", notice.Location)
	}
	if notice.Place() != "near Leeds, United Kingdom" {
		t.Errorf("the place is %q", notice.Place())
	}
	if !strings.Contains(email.Text, "Device: Firefox on Windows\n\nLocation: near Leeds, United Kingdom\n\nIP address: 192.0.2.1") {
		t.Errorf("the text is %q", email.Text)
	}
	if !strings.Contains(email.HTML, "<p>Location: near Leeds, United Kingdom</p>") {
		t.Errorf("the HTML is %q", email.HTML)
	}
}

func TestItKeepsOnlyTheTownRegionAndCountryWhateverElseTheLocatorGives(t *testing.T) {
	parallel(t)

	notice, _, _ := noticeOfNewSignIn(t, locatedAt(gives{
		{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}, {Key: "latitude", Value: 53.8}, {Key: "longitude", Value: -1.55},
		{Key: "postcode", Value: "LS1 4DY"}, {Key: "region", Value: keyring.Meta{{Key: "not", Value: "text"}}},
	}))

	if want := (keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}}); !reflect.DeepEqual(notice.Location, want) {
		t.Errorf("the location is %+v", notice.Location)
	}
}

func TestItLeavesOutBlankPartsOfALocationAndALocationWithNothingElse(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name    string
		located keyring.Location
		kept    keyring.Location
	}{
		{"an empty city", keyring.Location{{Key: "city", Value: ""}, {Key: "region", Value: "\t "}, {Key: "country", Value: "GB"}}, keyring.Location{{Key: "country", Value: "GB"}}},
		{"only blank parts", keyring.Location{{Key: "city", Value: ""}, {Key: "country", Value: " "}}, nil},
		{"Cloudflare's Tor country", keyring.Location{{Key: "country", Value: "T1"}}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			notice, _, _ := noticeOfNewSignIn(t, locatedAt(gives(c.located)))

			if !reflect.DeepEqual(notice.Location, c.kept) {
				t.Errorf("the location is %+v, want %+v", notice.Location, c.kept)
			}
		})
	}
}

func TestItSaysOnlyTheCountryWhenThatIsAllTheLocatorKnows(t *testing.T) {
	parallel(t)

	notice, email, _ := noticeOfNewSignIn(t, locatedAt(fakeAt(t, keyring.Location{{Key: "country", Value: "GB"}})))

	if notice.Place() != "United Kingdom" || !strings.Contains(email.Text, "Location: United Kingdom") {
		t.Errorf("the place is %q, the text %q", notice.Place(), email.Text)
	}
}

func TestItSaysNothingOfWhereASignInCameFromWhenNothingPlacedIt(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name      string
		configure func(cfg *keyring.Config)
	}{
		{"no locator", func(*keyring.Config) {}},
		{"a locator that can't place it", locatedAt(gives(nil))},
		{"a locator with only coordinates", locatedAt(gives{{Key: "latitude", Value: 53.8}, {Key: "longitude", Value: -1.55}})},
	} {
		t.Run(c.name, func(t *testing.T) {
			notice, email, _ := noticeOfNewSignIn(t, c.configure)

			if notice.Location != nil || notice.Place() != "" {
				t.Errorf("the location is %+v", notice.Location)
			}
			if strings.Contains(email.Text, "Location") || !strings.Contains(email.Text, "IP address: 192.0.2.1") {
				t.Errorf("the text is %q", email.Text)
			}
		})
	}
}

func TestItStillSendsTheEmailWithoutALocationWhenTheLocatorFailsAndReportsIt(t *testing.T) {
	parallel(t)

	notice, email, client := noticeOfNewSignIn(t, locatedAt(failingLocator{}))

	if notice.Location != nil || strings.Contains(email.Text, "Location") {
		t.Errorf("the location is %+v, the text %q", notice.Location, email.Text)
	}
	client.AssertReported(errNowhere)
}

func TestItShowsAPlaceFromTheLocatorAsPlainTextCutToOneLine(t *testing.T) {
	parallel(t)

	notice, email, _ := noticeOfNewSignIn(t, locatedAt(fakeAt(t, keyring.Location{{Key: "city", Value: "<b>Leeds\n\nnext"}, {Key: "country", Value: "GB"}})))

	if city, _ := notice.Location.Get("city"); city != "<b>Leeds next" {
		t.Errorf("the city is %q", city)
	}
	if !strings.Contains(email.HTML, "<p>Location: near &lt;b&gt;Leeds next, United Kingdom</p>") || strings.Contains(email.HTML, "<b>Leeds") {
		t.Errorf("the HTML is %q", email.HTML)
	}
	if !strings.Contains(email.Text, "Location: near <b>Leeds next, United Kingdom\n") {
		t.Errorf("the text is %q", email.Text)
	}
}

func TestItLeavesOutAPartOfALocationThatDoesntLookLikeAPlace(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		name    string
		located keyring.Location
		kept    keyring.Location
		place   string
	}{
		{"a city past 64 characters", keyring.Location{{Key: "city", Value: strings.Repeat("a", 600)}, {Key: "country", Value: "GB"}}, keyring.Location{{Key: "country", Value: "GB"}}, "United Kingdom"},
		{"a city shaped like a domain", keyring.Location{{Key: "city", Value: "evil.example"}, {Key: "region", Value: "Leeds"}}, keyring.Location{{Key: "region", Value: "Leeds"}}, "near Leeds"},
		{"control and formatting characters, but the zero-width joiners", keyring.Location{{Key: "city", Value: "Lee\u202Eds\u0007\u200B"}, {Key: "region", Value: "Ab\u200Cc\u200Dd"}, {Key: "country", Value: "GB"}},
			keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "region", Value: "Ab\u200Cc\u200Dd"}, {Key: "country", Value: "GB"}}, "near Leeds, United Kingdom"},
	} {
		t.Run(c.name, func(t *testing.T) {
			notice, email, _ := noticeOfNewSignIn(t, locatedAt(gives(c.located)))

			if !reflect.DeepEqual(notice.Location, c.kept) {
				t.Errorf("the location is %+v, want %+v", notice.Location, c.kept)
			}
			// The random device ID or signature in the report URL can contain "aaaa".
			_, after, _ := strings.Cut(email.Text, "\n\nLocation: ")
			place, _, _ := strings.Cut(after, "\n\nIP address: ")
			if place != c.place {
				t.Errorf("the place in the email is %q, want %q", place, c.place)
			}
			if strings.Contains(email.Text, "\u202E") || strings.Contains(email.Text, "evil.example") {
				t.Error("the email contains a bidi override or a domain from the locator")
			}
		})
	}
}

func TestItGivesTheLocationToTheAppsOwnEmail(t *testing.T) {
	parallel(t)

	client := newApp(t, quick(withDevices, locatedAt(fakeAt(t, keyring.Location{{Key: "city", Value: "Leeds"}, {Key: "country", Value: "GB"}})), func(cfg *keyring.Config) {
		cfg.Notifications.Mail = func(_ context.Context, notice keyring.SecurityNotice) mail.Mailable {
			country, _ := notice.Location.Get("country")

			return mail.Message{Subject: "Seen", Text: "Seen " + notice.Place() + " (" + country.(string) + ")."}
		}
	}))
	fake := mailtest.New(client)
	createUser(t, client, "taylor@example.test")

	signedInBrowser(t, client, firefox)

	if sent := queuedTo(fake, "taylor@example.test"); len(sent) != 1 || sent[0].Text != "Seen near Leeds, United Kingdom (GB)." {
		t.Errorf("%+v", sent)
	}
}

// countingLocated counts how often it's asked, placing every request in
// Britain.
type countingLocated struct{ asked *atomic.Int32 }

func (l countingLocated) Locate(*web.Request) (keyring.Location, error) {
	l.asked.Add(1)

	return keyring.Location{{Key: "country", Value: "GB"}}, nil
}

func TestItAsksTheLocatorNothingForANoticeThatIsOff(t *testing.T) {
	parallel(t)

	for _, on := range []bool{false, true} {
		t.Run(map[bool]string{false: "off", true: "on"}[on], func(t *testing.T) {
			var asked atomic.Int32
			client := newApp(t, passwords(passwordAction{}, locatedAt(countingLocated{&asked}), func(cfg *keyring.Config) {
				if !on {
					cfg.Notifications.Off = []string{"password_changed"}
				}
			}))
			fake := mailtest.New(client)
			createUser(t, client, "taylor@example.test")
			here := signedInBrowser(t, client, "Browser 1")
			before := asked.Load()

			here.PutJSON("/user/password", changing(password, fresh)).AssertOK()

			var told []*mail.Email
			for _, queued := range queuedTo(fake, "taylor@example.test") {
				if queued.Subject == "Your password was changed" {
					told = append(told, queued)
				}
			}
			if !on && (asked.Load() != before || len(told) != 0) {
				t.Errorf("asked %d times for a notice that's off, %d sent", asked.Load()-before, len(told))
			}
			if on && (asked.Load() != before+1 || len(told) != 1 || !strings.Contains(told[0].Text, "Location: United Kingdom")) {
				t.Errorf("asked %d times, sent %+v", asked.Load()-before, told)
			}
		})
	}
}

func TestACountryIsNamedInEnglishFromTheTableEveryPortShares(t *testing.T) {
	parallel(t)

	for code, name := range map[string]string{
		"GB": "United Kingdom",
		"US": "United States",
		"gb": "United Kingdom",
		// Where older ICU says "Macedonia", "Swaziland" and "Turkey".
		"MK":      "North Macedonia",
		"SZ":      "Eswatini",
		"TR":      "Türkiye",
		"XK":      "Kosovo",
		"QQ":      "QQ",
		"England": "England",
	} {
		if got := (keyring.SecurityNotice{Location: keyring.Location{{Key: "country", Value: code}}}).Place(); got != name {
			t.Errorf("%s is %q, want %q", code, got, name)
		}
	}
}

func TestThePlaceIsAsTheLocatorGaveItWhenItIsNoCountryCode(t *testing.T) {
	parallel(t)

	for _, c := range []struct {
		location keyring.Location
		place    string
	}{
		{keyring.Location{{Key: "region", Value: "Yorkshire"}, {Key: "country", Value: " "}}, "near Yorkshire"},
		{keyring.Location{{Key: "city", Value: "Leeds"}}, "near Leeds"},
		{keyring.Location{{Key: "country", Value: "T1"}}, "T1"},
		{keyring.Location{{Key: "latitude", Value: 53.8}, {Key: "longitude", Value: -1.55}}, ""},
	} {
		if got := (keyring.SecurityNotice{Location: c.location}).Place(); got != c.place {
			t.Errorf("%+v is %q, want %q", c.location, got, c.place)
		}
	}
}

func TestEveryNoticeSaysWhereAfterTheDeviceAndNothingWithoutALocation(t *testing.T) {
	parallel(t)

	for _, kind := range []string{
		"new_device", "password_changed", "password_removed", "password_outcome_unknown",
		"authenticator_added", "authenticator_removed", "second_factor_failed", "recovery_code_used",
		"recovery_codes_generated", "suspicious_activity", "account_locked", "clone_suspected",
		"email_changed", "email_change_reverted",
	} {
		notice := keyring.SecurityNotice{Type: kind, When: "Monday", Device: "Firefox on Windows", IP: "127.0.0.1", Name: "YubiKey", Reasons: "Testing.", URL: "https://example.com/x"}
		without := notice.Build(t.Context()).Text
		notice.Location = keyring.Location{{Key: "country", Value: "GB"}}
		with := notice.Build(t.Context()).Text

		if !strings.Contains(with, "Device: Firefox on Windows\n\nLocation: United Kingdom\n\nIP address: 127.0.0.1") || strings.Contains(without, "Location") {
			t.Errorf("%s: %q, and without one %q", kind, with, without)
		}
	}
}
