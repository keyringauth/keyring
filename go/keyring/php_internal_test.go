package keyring

import (
	"math"
	"slices"
	"strings"
	"testing"
)

func TestTextIsScrubbedAsMbScrubDoes(t *testing.T) {
	t.Parallel()

	// What PHP 8's mb_scrub($text, 'UTF-8') gives for each.
	for text, want := range map[string]string{
		"valid é":          "valid é",
		"a\xffb":           "a?b",
		"\xff\xfe":         "??",
		"\xe2\x82":         "?",
		"\xe2\x82a":        "?a",
		"\xf0\x9f\x98":     "?",
		"\xed\xa0\x80":     "???",
		"\xc0\xaf":         "??",
		"\xf4\x90\x80\x80": "????",
		"\xe0\x80\xaf":     "???",
		"�":                "�",
	} {
		if got := scrubbed(text); got != want {
			t.Errorf("scrubbed(%q) is %q, want %q", text, got, want)
		}
	}
}

func TestTextIsLimitedAsStrLimitDoes(t *testing.T) {
	t.Parallel()

	for _, c := range []struct {
		text  string
		limit int
		want  string
	}{
		{"short", 500, "short"},
		{"fits  ", 6, "fits  "},
		{"ab   cd", 4, "ab"},
		// Wide characters take two columns, as mb_strwidth() counts them.
		{strings.Repeat("界", 300) + "  x", 500, strings.Repeat("界", 250)},
		{"a界b", 2, "a"},
		{strings.Repeat("é", 501), 500, strings.Repeat("é", 500)},
	} {
		if got := limited(c.text, c.limit); got != c.want {
			t.Errorf("limited(%q, %d) is %q, want %q", c.text, c.limit, got, c.want)
		}
	}
}

func TestUserAgentsAreKeptAsThePHPPackageKeepsThem(t *testing.T) {
	t.Parallel()

	if got := storedUserAgent(""); got != nil {
		t.Errorf("no user agent is kept as %q, want none", *got)
	}
	if got := storedUserAgent("Browser\xff 1"); got == nil || *got != "Browser? 1" {
		t.Errorf("a user agent with a bad byte is kept as %v", got)
	}
	if got := storedUserAgent(strings.Repeat("a", 499) + " b"); got == nil || *got != strings.Repeat("a", 499) {
		t.Errorf("a long user agent is kept as %d bytes", len(*got))
	}
}

func TestDetailsAreWrittenAsJsonEncodeWritesThem(t *testing.T) {
	t.Parallel()

	// A variable, so 0.1 + 0.2 is added as floats are, not folded exactly.
	tenth := 0.1

	// What PHP's json_encode() gives for the same array.
	for _, c := range []struct {
		value any
		want  string
	}{
		{Meta{{"a/b", "\u00e9\U0001F600\u2028<>&\x7f\x01\"\\/"}}, `{"a\/b":"\u00e9\ud83d\ude00\u2028<>&` + "\x7f" + `\u0001\"\\\/"}`},
		{Meta{{"e", []string{}}, {"n", []int(nil)}, {"m", Meta{}}, {"x", map[string]any{}}}, `{"e":[],"n":[],"m":[],"x":[]}`},
		{Meta{{"0", "x"}, {"1", "y"}}, `["x","y"]`},
		{Meta{{"1", "x"}, {"0", "y"}}, `{"1":"x","0":"y"}`},
		{Meta{{"a", 1}, {"b", 2}, {"a", 3}}, `{"a":3,"b":2}`},
		{Meta{{"z", map[string]any{"b": 1, "a": "x"}}}, `{"z":{"a":"x","b":1}}`},
		{Meta{{"t", true}, {"f", false}, {"null", nil}, {"p", (*int64)(nil)}}, `{"t":true,"f":false,"null":null,"p":null}`},
		{Meta{{"tabs", "\b\f\n\r\t"}}, `{"tabs":"\b\f\n\r\t"}`},
		{[]any{1e15, 1e16, 1e17, 1e20, 0.0001, 0.00001, 1.5e-7, -2.5, 1.25e+30, tenth + 2*tenth, math.Copysign(0, -1), 3.0, 123456789.125},
			`[1000000000000000,10000000000000000,1.0e+17,1.0e+20,0.0001,1.0e-5,1.5e-7,-2.5,1.25e+30,0.30000000000000004,-0,3,123456789.125]`},
	} {
		got, err := phpJSON(c.value)
		if err != nil || got != c.want {
			t.Errorf("phpJSON(%#v) is %s (%v), want %s", c.value, got, err, c.want)
		}
	}

	for _, value := range []any{Meta{{"bad\xff", 1}}, math.NaN(), math.Inf(1), func() {}, map[int]string{1: "a"}} {
		if got, err := phpJSON(value); err == nil {
			t.Errorf("phpJSON(%#v) is %s, want an error, as json_encode() refuses it", value, got)
		}
	}
}

func TestEveryTypeOfKeyringsHasThePHPPackagesSeverity(t *testing.T) {
	t.Parallel()

	for entryType, want := range map[string]Severity{
		"signed_in": SeverityInfo, "signed_out": SeverityInfo, "session_ended": SeverityInfo, "sessions_revoked": SeverityInfo,
		"new_device": SeverityNotice, "recovery_code_used": SeverityNotice, "provider_unlinked": SeverityNotice,
		"factor_failed": SeverityWarning, "second_factor_failed": SeverityWarning, "locked_out": SeverityWarning,
		"account_locked": SeverityWarning, "refusals_limited": SeverityWarning,
		"clone_suspected": SeverityCritical, "verification_refused": SeverityCritical,
		"password_outcome_unknown": SeverityNotice, "password_removed": SeverityNotice,
		"password_removal_refused": SeverityWarning, "acme.exported": SeverityInfo,
	} {
		if got := SeverityOf(entryType); got != want {
			t.Errorf("SeverityOf(%s) is %s, want %s", entryType, got, want)
		}
	}
	// The PHP package's 46, and password_outcome_unknown, which only the
	// ports write: the PHP package has no deadline to stop a password
	// action at.
	if len(SecurityLogTypes) != 47 || len(slices.Compact(slices.Sorted(slices.Values(SecurityLogTypes)))) != 47 {
		t.Errorf("there are %d types, want the PHP package's 46 and password_outcome_unknown", len(SecurityLogTypes))
	}
}

func TestEntryIDsGoUpWithinAMillisecond(t *testing.T) {
	t.Parallel()

	ids := make([]string, 1000)
	for i := range ids {
		ids[i] = nextEventID()
	}
	if !slices.IsSorted(ids) || len(slices.Compact(slices.Clone(ids))) != len(ids) {
		t.Error("IDs made one after another don't go up")
	}
	if ulidOf(0, 0, 0) != strings.Repeat("0", 26) || ulidOf(1<<48-1, 1<<16-1, math.MaxUint64) != "7zzzzzzzzzzzzzzzzzzzzzzzzz" {
		t.Error("ULIDs aren't written as Crockford base32")
	}
}
