package actions

import (
	"context"
	"time"

	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

// UpdateUserPassword changes the signed-in user's password, as the PHP
// package's UpdateUserPassword stub: Keyring's password rules for the
// user, then the new hash, with updated_at, as Eloquent's save() writes it.
type UpdateUserPassword struct{}

// Update validates and saves the new password.
func (UpdateUserPassword) Update(ctx context.Context, user *models.User, input map[string]any) error {
	return savePassword(ctx, user, input)
}

// ResetUserPassword resets a forgotten password, as the PHP package's
// ResetUserPassword stub, with the same rules and save.
type ResetUserPassword struct{}

// Reset validates and saves the new password.
func (ResetUserPassword) Reset(ctx context.Context, user *models.User, input map[string]any) error {
	return savePassword(ctx, user, input)
}

// savePassword checks the input's password with Keyring's rules for the
// user, and saves its hash, as the stubs' forceFill()->save() does.
func savePassword(ctx context.Context, user *models.User, input map[string]any) error {
	rules, err := keyring.From[models.User](ctx).PasswordRules(ctx, user)
	if err != nil {
		return err
	}
	password, err := rules.Check(ctx, input)
	if err != nil {
		return err
	}

	hashed, err := hash.Make(ctx, password)
	if err != nil {
		return err
	}

	// Whole seconds, as the PHP app writes them.
	now := date.Now(ctx).UTC().Truncate(time.Second)
	_, err = db.Table("users").Where("id", "=", user.ID).Update(ctx, db.Values{"password": hashed, "updated_at": now})

	return err
}
