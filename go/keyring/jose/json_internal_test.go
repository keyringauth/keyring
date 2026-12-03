package jose

import "testing"

func TestAStringEndingInABackslashNeverEnds(t *testing.T) {
	for _, data := range []string{`"\`, `"abc\`, `"\\\`} {
		if _, ok := endOfString([]byte(data), 1); ok {
			t.Errorf("%s ends", data)
		}
	}

	// phpReadable is only called on valid JSON, but doesn't panic on this.
	if phpReadable([]byte(`{"a":"\`), 512) {
		t.Error("a string ending in a backslash is readable")
	}

	if end, ok := endOfString([]byte(`"a\"b\\"`), 1); !ok || end != 7 {
		t.Errorf("an escaped quote and backslash end at %d, %v", end, ok)
	}
}
