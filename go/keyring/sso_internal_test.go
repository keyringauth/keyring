package keyring

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

func TestAProvidersNameIsHeadlinedAsStrHeadlineDoes(t *testing.T) {
	t.Parallel()

	// What Laravel's Str::headline() gives for each.
	for name, want := range map[string]string{
		"OKTA":        "O K T A",
		"AzureAD":     "Azure A D",
		"b2c":         "B2C",
		"my_IDP":      "My I D P",
		"my-provider": "My Provider",
		"idp":         "Idp",
		"Corp":        "Corp",
		"keycloak2go": "Keycloak2Go",
		"x_y-Z":       "X Y Z",
		"a1b":         "A1B",
		"__a--b__":    "A B",
	} {
		if got := headline(name); got != want {
			t.Errorf("headline(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestAFreshnessThatIsntKnownCountsAsNever(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		modes []SSOFreshness
		want  SSOFreshness
	}{
		{nil, Never},
		{[]SSOFreshness{""}, Never},
		{[]SSOFreshness{"", RoundTrip}, RoundTrip},
		{[]SSOFreshness{RoundTrip, Reauthenticate}, Reauthenticate},
		{[]SSOFreshness{Reauthenticate, Never}, Never},
		{[]SSOFreshness{"roundtrip"}, Never},
		{[]SSOFreshness{RoundTrip, "roundtrip"}, Never},
		{[]SSOFreshness{"ROUND_TRIP", ""}, Never},
	} {
		if got := strictestFreshness(c.modes...); got != c.want {
			t.Errorf("strictestFreshness(%q) = %q, want %q", c.modes, got, c.want)
		}
	}
}

func TestACallbacksQueryIsReadAsParseStrReadsIt(t *testing.T) {
	t.Parallel()

	// What PHP 8.5's parse_str() gives for each, an array as a list of its
	// last value.
	for raw, want := range map[string]CallbackQuery{
		"state=%zz&code=a%":         {"state": "%zz", "code": "a%"},
		"state=a%2":                 {"state": "a%2"},
		"state=%41%2b+b":            {"state": "A+ b"},
		"state[=x":                  {"state_": "x"},
		"state]=x":                  {"state]": "x"},
		"st.ate=1&c ode=2":          {"st_ate": "1", "c_ode": "2"},
		"state=a&state[]=b":         {"state": []any{"b"}},
		"state[]=b&state=a":         {"state": "a"},
		"state[x]=1":                {"state": []any{"1"}},
		"%00state=1":                {},
		"sta%00te=2":                {"sta": "2"},
		"+state=3":                  {"state": "3"},
		"=x&state":                  {"state": ""},
		"a%2Bb=c+d":                 {"a+b": "c d"},
		"state[a=1":                 {"state_a": "1"},
		"state[a.b=1":               {"state_a_b": "1"},
		"state[a]b=1":               {"state": []any{"1"}},
		"[]=1&code=x&&error=denied": {"code": "x", "error": "denied"},
	} {
		if got := callbackQuery(raw); !reflect.DeepEqual(got, want) {
			t.Errorf("callbackQuery(%q) = %#v, want %#v", raw, got, want)
		}
	}
}

func TestAProvidersAnswerIsReadUpToAMebibyte(t *testing.T) {
	t.Parallel()

	read := func(n int) error {
		body := &limitedBody{ReadCloser: io.NopCloser(bytes.NewReader(make([]byte, n))), left: ssoBodyLimit}
		_, err := io.ReadAll(body)

		return err
	}

	if err := read(ssoBodyLimit); err != nil {
		t.Errorf("a mebibyte: %v", err)
	}
	if err := read(ssoBodyLimit + 1); !errors.Is(err, errSSOBodyTooLarge) {
		t.Errorf("a byte more: %v", err)
	}
	if ssoTransport() != ssoTransport() {
		t.Error("each request has a transport of its own")
	}
	if !strings.Contains(errSSOBodyTooLarge.Error(), "1 MiB") {
		t.Error(errSSOBodyTooLarge)
	}
}
