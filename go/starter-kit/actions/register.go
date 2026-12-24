// Package actions holds the account actions Keyring calls: validate the
// form and save. Keyring checks whether an address is taken itself, after
// Validate and before Create, so these never do.
//
// New passwords are checked with Keyring's PasswordRules, as the PHP
// package's published actions check them: long enough for the account (15
// characters without a second factor, 8 with one), not too long, not a
// common or breached password, and not made of the app's name or the
// user's own name and address. Change the lengths and the breach check in
// keyring.Config's Passwords.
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
// a name, an address and a password, with Keyring's password rules. With
// Keyring's password factor off (PASSWORD_SIGN_IN=false), there's no
// password: the new user signs in with an emailed code.
type CreateNewUser struct{}

// registration is the registration form. Addresses are stored lowercased,
// and Keyring lowercases what's typed at sign in.
type registration struct {
	Name     string `json:"name"`
	Email    string `json:"email" transform:"lowercase"`
	Password string `json:"password"`
}

// Rules checks the form. There's no user yet, so the name and address
// given count as the words a password mustn't be made of.
func (f *registration) Rules(r *web.Request) (validation.Rules, error) {
	fields := []validation.FieldRules{
		rule.Field(&f.Name, rule.Required, rule.Max(255)),
		rule.Field(&f.Email, rule.Required, rule.Email, rule.Max(255)),
	}

	k := keyring.From[models.User](r)
	if k.Config().Factors.Password {
		passwords, err := k.PasswordRules(r, nil)
		if err != nil {
			return validation.Rules{}, err
		}
		fields = append(fields, rule.Field(&f.Password, passwords.Context(f.Name, f.Email)))
	}

	return validation.For(f, fields...), nil
}

// Validate checks the registration form.
func (CreateNewUser) Validate(r *web.Request) (map[string]any, error) {
	form, err := r.Validate[registration]()
	if err != nil {
		return nil, err
	}

	validated := map[string]any{"name": form.Name, "email": form.Email}
	if keyring.From[models.User](r).Config().Factors.Password {
		validated["password"] = form.Password
	}

	return validated, nil
}

// Create creates the user, with their address not verified yet, and no
// password when Validate gave none.
func (CreateNewUser) Create(ctx context.Context, input map[string]any) (*models.User, error) {
	name, _ := input["name"].(string)
	email, _ := input["email"].(string)

	var hashed *string
	if password, ok := input["password"].(string); ok {
		made, err := hash.Make(ctx, password)
		if err != nil {
			return nil, err
		}
		hashed = &made
	}

	now := now(ctx)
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

	return &models.User{ID: id, Name: name, Email: email, Password: hashed, CreatedAt: &now, UpdatedAt: &now}, nil
}

// now is the time as a timestamp column keeps it: whole seconds, as PHP's
// timestamp() does.
func now(ctx context.Context) time.Time {
	return date.Now(ctx).UTC().Truncate(time.Second)
}
