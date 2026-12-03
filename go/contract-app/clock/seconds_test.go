package clock

import "testing"

func TestTheHeaderTakesAPlainWholeNumberOfSeconds(t *testing.T) {
	for value, want := range map[string]int{"0": 0, "960": 960, "999999999": 999_999_999, "000000960": 960} {
		if got, ok := seconds(value); !ok || got != want {
			t.Errorf("seconds(%q) = %d, %v, want %d, true", value, got, ok, want)
		}
	}
}

func TestAnythingElseIsRefused(t *testing.T) {
	for _, value := range []string{"960.5", "-5", "+960", "1e3", "", "0x10", "soon", "1000000000", " 960", "٣"} {
		if got, ok := seconds(value); ok {
			t.Errorf("seconds(%q) = %d, true, want it refused", value, got)
		}
	}
}
