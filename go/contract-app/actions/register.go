// Package actions holds the contract app's account actions, which Keyring
// runs, as the PHP package's published stubs (app/Actions/Keyring) are.
package actions

import (
	"context"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"
	"go.laravel.com/validation"
	"go.laravel.com/validation/rule"
	"go.laravel.com/web"

	keyring "keyringauth.com/go"

	"app/models"
)

// CreateNewUser registers users, as the PHP package's CreateNewUser stub:
// a name, an address and a password, with Keyring's password rules.
type CreateNewUser struct{}

// registration is the registration form.
type registration struct {
	Name     string `json:"name"`
	Email    string `json:"email" transform:"lowercase"`
	Password string `json:"password"`
}

// Rules checks the form: Keyring's rules for the password, with the name
// and address given as the words of a user registering. Whether the
// address is taken is Keyring's to check.
func (f *registration) Rules(r *web.Request) (validation.Rules, error) {
	passwords, err := keyring.From[models.User](r).PasswordRules(r, nil)
	if err != nil {
		return validation.Rules{}, err
	}

	return validation.For(f,
		rule.Field(&f.Name, rule.Required, rule.Max(255)),
		rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255)),
		rule.Field(&f.Password, passwords.Context(f.Name, f.Email)),
	), nil
}

// Validate checks the registration form.
func (CreateNewUser) Validate(r *web.Request) (map[string]any, error) {
	form, err := r.Validate[registration]()
	if err != nil {
		return nil, err
	}

	return map[string]any{"name": form.Name, "email": form.Email, "password": form.Password}, nil
}

// Create creates the user, with their address not verified yet, as the
// PHP stub's User::create() leaves it.
func (CreateNewUser) Create(ctx context.Context, input map[string]any) (*models.User, error) {
	name, _ := input["name"].(string)
	email, _ := input["email"].(string)
	password, _ := input["password"].(string)

	hashed, err := hash.Make(ctx, password)
	if err != nil {
		return nil, err
	}

	// Whole seconds, as the PHP app writes them.
	now := date.Now(ctx).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(ctx, db.Values{
		"name":       name,
		"email":      email,
		"password":   hashed,
		"created_at": now,
		"updated_at": now,
	})
	if err != nil {
		return nil, err
	}

	return &models.User{ID: id, Name: name, Email: email, Password: &hashed, CreatedAt: &now, UpdatedAt: &now}, nil
}

// CreateUserWithoutPassword registers users without a password, as the
// PHP contract app's action in passwordless mode: a name and an address.
// The new account signs in with a code emailed to it.
type CreateUserWithoutPassword struct{}

// passwordlessRegistration is the registration form without a password.
type passwordlessRegistration struct {
	Name  string `json:"name"`
	Email string `json:"email" transform:"lowercase"`
}

// Rules checks the form. Whether the address is taken is Keyring's to
// check.
func (f *passwordlessRegistration) Rules() validation.Rules {
	return validation.For(f,
		rule.Field(&f.Name, rule.Required, rule.Max(255)),
		rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255)),
	)
}

// Validate checks the registration form.
func (CreateUserWithoutPassword) Validate(r *web.Request) (map[string]any, error) {
	form, err := r.Validate[passwordlessRegistration]()
	if err != nil {
		return nil, err
	}

	return map[string]any{"name": form.Name, "email": form.Email}, nil
}

// Create creates the user, with no password and their address not
// verified yet.
func (CreateUserWithoutPassword) Create(ctx context.Context, input map[string]any) (*models.User, error) {
	name, _ := input["name"].(string)
	email, _ := input["email"].(string)

	// Whole seconds, as the PHP app writes them.
	now := date.Now(ctx).UTC().Truncate(time.Second)
	id, err := db.Table("users").InsertGetID(ctx, db.Values{
		"name":       name,
		"email":      email,
		"created_at": now,
		"updated_at": now,
	})
	if err != nil {
		return nil, err
	}

	return &models.User{ID: id, Name: name, Email: email, CreatedAt: &now, UpdatedAt: &now}, nil
}
