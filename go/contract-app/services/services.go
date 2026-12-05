// Package services holds the contract app's own services.
package services

import (
	"context"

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

// From returns the contract app's services.
func From(ctx context.Context) *Services {
	return laravel.ServicesOf[*Services](ctx)
}
