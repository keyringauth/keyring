package policies

import (
	"context"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/laraveltest"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

var password = []keyring.Verification{{Factor: "password", Categories: []string{keyring.Knowledge}, At: time.Now()}}

func TestThePolicyGoesByTheUsersName(t *testing.T) {
	// The application's clock, which trust is read by.
	ctx := laraveltest.New(t, laravel.Options{}).Context()
	trusted := time.Now().Add(time.Hour)
	onTrusted := keyring.Attempt{}
	onTrusted.ResolveDevice(&keyring.Device{ID: "device", TrustedUntil: &trusted})
	unknown := keyring.Attempt{}

	for name, test := range map[string]struct {
		user    string
		attempt keyring.Attempt
		alone   bool
	}{
		"trusting, on a device they trust":      {user: "Trusting Tess", attempt: onTrusted, alone: true},
		"trusting, on a device nothing knows":   {user: "Trusting Tess", attempt: unknown},
		"wary, with nothing found":              {user: "Wary Will", attempt: unknown, alone: true},
		"wary, with a new device found":         {user: "Wary Will", attempt: keyring.Attempt{Risk: &keyring.Risk{Findings: []keyring.Finding{{Signal: "new_device"}}}}},
		"anyone else, on a device they trust":   {user: "Taylor", attempt: onTrusted},
		"anyone else, on a device nobody knows": {user: "Taylor", attempt: unknown},
	} {
		t.Run(name, func(t *testing.T) {
			if got := Policy(ctx, &models.User{Name: test.user}, test.attempt).IsMetBy(password); got != test.alone {
				t.Errorf("the password alone meets it: %v, want %v", got, test.alone)
			}
		})
	}
}

func TestBanishedUsersMayNotSignIn(t *testing.T) {
	if AllowSignIn(context.Background(), &models.User{Name: "Banished Ben"}) {
		t.Error("a banished user may sign in")
	}
	if !AllowSignIn(context.Background(), &models.User{Name: "Welcome Wanda"}) {
		t.Error("a welcome user may not sign in")
	}
}

func TestBlockedUsersAreRefusedAtSignIn(t *testing.T) {
	for name, test := range map[string]struct {
		user    string
		purpose string
		refused bool
	}{
		"blocked, signing in":   {user: "Blocked Bea", purpose: keyring.PurposeLogin, refused: true},
		"blocked, confirming":   {user: "Blocked Bea", purpose: keyring.PurposeConfirm},
		"unblocked, signing in": {user: "Unblocked Una", purpose: keyring.PurposeLogin},
	} {
		t.Run(name, func(t *testing.T) {
			c := &keyring.StepContext[models.User]{User: &models.User{Name: test.user}, Attempt: keyring.Attempt{Purpose: test.purpose}}
			if err := (RefuseBlocked{}).Handle(nil, c); err != nil {
				t.Fatal(err)
			}
			if c.Failed() != test.refused {
				t.Errorf("refused: %v, want %v", c.Failed(), test.refused)
			}
		})
	}
}
