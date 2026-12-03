package risk

import (
	"net/http/httptest"
	"slices"
	"testing"

	"go.laravel.com/web"

	"github.com/keyringphp/keyring/go/keyring"
)

// found is a signal that always finds something.
type found struct{}

func (found) Assess(*keyring.Assessment) (*keyring.Finding, error) {
	return &keyring.Finding{Signal: "found", Score: 10, Reason: "Found."}, nil
}

func TestASignalRunsOnlyWhenTheRequestNamesIt(t *testing.T) {
	signal := OnlyWhenAsked{Name: "found", Signal: found{}}

	for header, runs := range map[string]bool{
		"":                      false,
		"new_device":            false,
		"found":                 true,
		"new_device, found ":    true,
		"new_device,foundation": false,
	} {
		req := httptest.NewRequest("POST", "/login", nil)
		req.Header.Set(Header, header)
		finding, err := signal.Assess(&keyring.Assessment{Request: &web.Request{Request: req}})
		if err != nil {
			t.Fatal(err)
		}
		if (finding != nil) != runs {
			t.Errorf("%q: found %v, want %v", header, finding, runs)
		}
	}
}

func TestEachSignalKeepsWhereItRuns(t *testing.T) {
	var atRequests []string
	for _, signal := range Signals() {
		if slices.Contains(signal.(OnlyWhenAsked).Checkpoints(), keyring.CheckpointRequest) {
			atRequests = append(atRequests, signal.(OnlyWhenAsked).Name)
		}
	}

	if !slices.Equal(atRequests, []string{"session_fingerprint_changed"}) {
		t.Errorf("signals on signed-in requests: %v", atRequests)
	}
}
