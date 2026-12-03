// Package models holds the application's models.
package models

import (
	"context"
	"time"

	"go.laravel.com/db"

	"github.com/keyringphp/keyring/go/keyring"
)

// User is a user of the application, as a new Laravel application's is,
// but that a user may have no password, as one who signed up with an
// identity provider has none. Laravel Go's session guard and Keyring find
// users with auth.ModelUsers, by their email column.
//
// EmailVerifiedAt is what email verification reads: with
// Features.EmailVerification on, a new account verifies its address before
// it can add a sign-in method or reach the dashboard.
type User struct {
	ID              int64      `json:"id"`
	Name            string     `json:"name"`
	Email           string     `json:"email"`
	EmailVerifiedAt *time.Time `json:"email_verified_at"`
	Password        *string    `json:"-"`
	RememberToken   *string    `json:"-"`
	CreatedAt       *time.Time `json:"created_at"`
	UpdatedAt       *time.Time `json:"updated_at"`
}

// Updating refuses a save that changes the password or the address
// outside Keyring's flows, or takes an address held for someone else, as
// the PHP package's HasKeyring trait does. Keyring's Register refuses a
// user type without it while those are protected.
func (u *User) Updating(ctx context.Context, values db.Values) error {
	return keyring.From[User](ctx).GuardChanges(ctx, u, values)
}

// Shared is what every page gets as auth.user: never the password's hash.
func (u *User) Shared() map[string]any {
	return map[string]any{
		"id":            u.ID,
		"name":          u.Name,
		"email":         u.Email,
		"emailVerified": u.EmailVerifiedAt != nil,
	}
}
