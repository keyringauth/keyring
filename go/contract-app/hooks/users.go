// Package hooks holds the contract app's test hooks, which set up what a
// test needs. They're no part of Keyring.
package hooks

import (
	"net/http"
	"strings"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/str"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	"app/services"
)

// defaultPassword is the password of a user the test names none for.
const defaultPassword = "correct horse battery staple"

// NewUser is the body of POST /_keyring-test/users. Every field may be
// left out.
type NewUser struct {
	Email    *string `json:"email" transform:"lowercase"`
	Password *string `json:"password"`
	Name     *string `json:"name"`
}

// Rules checks the fields a test sends.
func (f *NewUser) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Email, rule.Email, rule.Max(255)),
		// Bcrypt hashes the first 72 bytes at most, and Laravel for Go refuses a
		// longer password rather than hash a prefix. The PHP hook takes any
		// length, so a test that sends more than 72 bytes is a 422 here.
		rule.Field(&f.Password, rule.Max(255), hash.Password),
		rule.Field(&f.Name, rule.Max(255)),
	)
}

// CreateUser answers POST /_keyring-test/users: a new user with a verified
// address, who can sign in with a password, or in passwordless mode one
// with no password, whose "password" is null.
func CreateUser(r *web.Request) *web.Response {
	input, err := r.Validate[NewUser]()
	if err != nil {
		return web.Fail(err)
	}

	email := "user-" + strings.ToLower(str.Random(12)) + "@example.test"
	if input.Email != nil {
		email = *input.Email
	}
	password := defaultPassword
	if input.Password != nil {
		password = *input.Password
	}
	name := "Contract User"
	if input.Name != nil {
		name = *input.Name
	}

	taken, err := db.Table("users").Where("email", "=", email).Exists(r)
	if err != nil {
		return web.Fail(err)
	}
	if taken {
		return conflict()
	}

	// In passwordless mode, nobody has one.
	var hashed any
	var answered any = password
	if services.Passwordless() {
		answered = nil
	} else if hashed, err = hash.Make(r, password); err != nil {
		return web.Fail(err)
	}

	// Whole seconds, as the PHP app writes them.
	now := date.Now(r).Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(r, db.Values{
		"name":              name,
		"email":             email,
		"email_verified_at": now,
		"password":          hashed,
		"created_at":        now,
		"updated_at":        now,
	})
	switch {
	// Another request took the address between the check and the insert.
	case db.IsUniqueViolation(err):
		return conflict()
	case err != nil:
		return web.Fail(err)
	}

	return web.JSON(map[string]any{"id": id, "email": email, "password": answered}).WithStatus(http.StatusCreated)
}

// conflict answers a test that names an address that already has an
// account.
func conflict() *web.Response {
	return web.JSON(map[string]any{"message": "An account with that address already exists."}).WithStatus(http.StatusConflict)
}
