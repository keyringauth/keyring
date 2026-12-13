// Package models holds the application's models.
package models

import (
	"context"
	"strconv"
	"time"

	"go.laravel.com/db"

	keyring "keyringauth.com/go"
)

// User is a user of the application, as a new Laravel application's is,
// but that a user may have no password, as one who signed up with an
// identity provider has none. Laravel for Go's session guard and Keyring find
// users with auth.ModelUsers, by their email column.
//
// It implements auth.Authenticatable, and auth.MustVerifyEmail, whose
// HasVerifiedEmail reads EmailVerifiedAt: with Features.EmailVerification
// on, a new account verifies its address before it can add a sign-in
// method or reach the dashboard.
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

// AuthIdentifier is the user's ID as text, as sessions and remember
// cookies keep it.
func (u User) AuthIdentifier() string {
	return strconv.FormatInt(u.ID, 10)
}

// AuthPassword is the user's password hash, or "" for a user with none.
func (u User) AuthPassword() string {
	if u.Password == nil {
		return ""
	}

	return *u.Password
}

// AuthRememberToken is the user's remember token, or "" for none.
func (u User) AuthRememberToken() string {
	if u.RememberToken == nil {
		return ""
	}

	return *u.RememberToken
}

// HasVerifiedEmail reports whether the user verified their address.
func (u User) HasVerifiedEmail() bool {
	return u.EmailVerifiedAt != nil
}

// EmailForVerification is the address to verify.
func (u User) EmailForVerification() string {
	return u.Email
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
