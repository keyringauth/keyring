package keyring

import (
	"reflect"
	"testing"
)

// Each feature keyring:install takes prints a Config.Features switch, so
// each must be one.
func TestEveryFeatureInstallingTakesIsASwitch(t *testing.T) {
	t.Parallel()

	features := reflect.TypeFor[Features]()
	for _, feature := range installFeatures {
		field, found := features.FieldByName(feature.field)
		if !found || field.Type.Kind() != reflect.Bool {
			t.Errorf("--feature=%s sets Features.%s, which isn't a bool on Features", feature.name, feature.field)
		}
	}
	for _, name := range defaultFeatures {
		known := false
		for _, feature := range installFeatures {
			known = known || feature.name == name
		}
		if !known {
			t.Errorf("the default feature %s isn't one keyring:install takes", name)
		}
	}
}
