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
		{nil, SSONever},
		{[]SSOFreshness{""}, SSONever},
		{[]SSOFreshness{"", SSORoundTrip}, SSORoundTrip},
		{[]SSOFreshness{SSORoundTrip, SSOReauthenticate}, SSOReauthenticate},
		{[]SSOFreshness{SSOReauthenticate, SSONever}, SSONever},
		{[]SSOFreshness{"roundtrip"}, SSONever},
		{[]SSOFreshness{SSORoundTrip, "roundtrip"}, SSONever},
		{[]SSOFreshness{"ROUND_TRIP", ""}, SSONever},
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

func TestSameMetaComparesDecodedJSON(t *testing.T) {
	t.Parallel()

	ptr := func(s string) *string { return &s }

	cases := []struct {
		name   string
		stored *string
		next   string
		want   bool
	}{
		{"nil stored", nil, `{}`, false},
		{"nil stored with empty next", nil, ``, false},
		{"identical compact JSON", ptr(`{"email":"a@example.test","provider":"google"}`), `{"email":"a@example.test","provider":"google"}`, true},
		{"MySQL-spaced JSON", ptr(`{"email": "a@example.test", "provider": "google"}`), `{"email":"a@example.test","provider":"google"}`, true},
		{"reordered object keys", ptr(`{"provider": "google", "email": "a@example.test"}`), `{"email":"a@example.test","provider":"google"}`, true},
		{"empty object spacing", ptr(`{ }`), `{}`, true},
		{"empty object vs empty array", ptr(`{}`), `[]`, false},
		{"nested reordered keys in array", ptr(`{"items": [1, {"b": 2, "a": 1}]}`), `{"items":[1,{"a":1,"b":2}]}`, true},
		{"array order matters", ptr(`{"items": [1, 2]}`), `{"items":[2,1]}`, false},
		{"int vs float preserved", ptr(`{"n": 1}`), `{"n":1.0}`, false},
		{"equal ints", ptr(`{"n": 1}`), `{"n":1}`, true},
		{"equal floats", ptr(`{"n": 1.5}`), `{"n":1.50}`, true},
		{"null value matches reordered", ptr(`{"provider": "google", "email": null}`), `{"email":null,"provider":"google"}`, true},
		{"null value differs from missing key", ptr(`{"email": null}`), `{}`, false},
		{"different string values", ptr(`{"email": "a@example.test"}`), `{"email":"b@example.test"}`, false},
		{"invalid stored vs empty array", ptr(`{bad`), `[]`, false},
		{"invalid stored vs identical invalid next", ptr(`{bad`), `{bad`, false},
		{"valid stored vs invalid next", ptr(`{}`), `{bad`, false},
		{"empty strings are invalid JSON", ptr(``), ``, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sameMeta(tc.stored, tc.next); got != tc.want {
				stored := "<nil>"
				if tc.stored != nil {
					stored = *tc.stored
				}
				t.Errorf("sameMeta(%q, %q) = %v, want %v", stored, tc.next, got, tc.want)
			}
		})
	}
}
