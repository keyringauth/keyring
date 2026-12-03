// Package risk is what the risk tests (contract/tests/risk.test.ts) need,
// as the PHP contract app has it: Keyring's signals, each run only for a
// request whose X-Keyring-Test-Signals header names it, as the PHP app's
// OnlyWhenAsked runs them. Every test shares the one app, so a signal that
// ran everywhere would change what every other test sees.
package risk

import (
	"slices"
	"strings"

	"github.com/keyringphp/keyring/go/keyring"
)

// Header names the signals a request asks for, separated by commas.
const Header = "X-Keyring-Test-Signals"

// OnlyWhenAsked is a signal that runs only for a request that names it.
type OnlyWhenAsked struct {
	Name   string
	Signal keyring.Signal
}

// Assess runs the signal when the request names it, and finds nothing
// otherwise.
func (s OnlyWhenAsked) Assess(a *keyring.Assessment) (*keyring.Finding, error) {
	asked := strings.Split(a.Request.Header.Get(Header), ",")
	for i := range asked {
		asked[i] = strings.TrimSpace(asked[i])
	}
	if !slices.Contains(asked, s.Name) {
		return nil, nil
	}

	return s.Signal.Assess(a)
}

// Checkpoints is where the signal runs.
func (s OnlyWhenAsked) Checkpoints() []keyring.Checkpoint {
	if placed, ok := s.Signal.(interface{ Checkpoints() []keyring.Checkpoint }); ok {
		return placed.Checkpoints()
	}

	return []keyring.Checkpoint{keyring.CheckpointLogin}
}

// Signals are every signal that runs without the network, by the name a
// request asks for it with, in the PHP app's order.
func Signals() []keyring.Signal {
	return []keyring.Signal{
		OnlyWhenAsked{"new_device", keyring.NewDevice{}},
		OnlyWhenAsked{"new_country", keyring.NewCountry{}},
		OnlyWhenAsked{"impossible_travel", keyring.ImpossibleTravel{}},
		OnlyWhenAsked{"repeated_factor_failures", keyring.RepeatedFactorFailures{}},
		OnlyWhenAsked{"success_after_failures", keyring.SuccessAfterFailures{}},
		OnlyWhenAsked{"credential_stuffing", keyring.CredentialStuffing{}},
		OnlyWhenAsked{"inactive_account", keyring.InactiveAccount{}},
		OnlyWhenAsked{"recently_changed_recovery", keyring.RecentlyChangedRecovery{}},
		OnlyWhenAsked{"session_fingerprint_changed", keyring.SessionFingerprintChanged{}},
	}
}
