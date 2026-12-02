// Package models holds the contract app's models.
package models

import "time"

// User is a user of the contract app, as a new Laravel application's is,
// but that a user may have no password, as one who signed up with an
// identity provider has none.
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
