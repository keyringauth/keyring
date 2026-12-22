package bootstrap_test

import (
	"testing"

	keyring "keyringauth.com/go"

	"app/bootstrap"
)

func TestTheLimitsForOneAddressAreRaisedOutOfTheWay(t *testing.T) {
	cfg := keyring.Config{Limits: keyring.Limits{PerIP: 20, Forms: 6, GuestForms: 6, LoginOptions: 60, Pages: 60}}
	bootstrap.Keyring(&cfg)

	// Every request comes from 127.0.0.1: sign-in attempts, passkey options,
	// emailed links' pages and a guest's presses are raised, a signed-in user's presses aren't.
	if cfg.Limits.PerIP != 10_000 || cfg.Limits.GuestForms != 10_000 || cfg.Limits.LoginOptions != 10_000 || cfg.Limits.Pages != 10_000 || cfg.Limits.Forms != 6 {
		t.Errorf("the limits are %+v, want PerIP, GuestForms, LoginOptions and Pages at 10,000 and Forms left at 6", cfg.Limits)
	}
}
