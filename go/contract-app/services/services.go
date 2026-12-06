// Package services holds the contract app's own services.
package services

import (
	"context"
	"os"

	laravel "go.laravel.com"

	"app/capture"
	"app/clock"
)

// Services are what the contract app builds for itself: the middleware
// that moves its clock, and the mailer that keeps its email.
type Services struct {
	Clock *clock.MoveClock
	Mail  *capture.Mailer
}

// Passwordless reports whether the app runs in passwordless mode
// (KEYRING_CONTRACT_PASSWORDLESS=1), as contract/README.md describes it: no
// password factor, emailed codes that sign in, and users without a
// password.
func Passwordless() bool {
	return os.Getenv("KEYRING_CONTRACT_PASSWORDLESS") == "1"
}

// From returns the contract app's services.
func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
