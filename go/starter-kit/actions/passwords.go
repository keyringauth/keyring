package actions

import (
	"context"

	"go.laravel.com/db"
	"go.laravel.com/hash"

	"github.com/keyringphp/keyring/go/keyring"

	"app/models"
)

// UpdateUserPassword changes the signed-in user's password, through
// Keyring's PUT /user/password.
type UpdateUserPassword struct{}

// Update validates and saves the new password.
func (UpdateUserPassword) Update(ctx context.Context, user *models.User, input map[string]any) error {
	return savePassword(ctx, user, input)
}

// ResetUserPassword resets a forgotten password, through Keyring's
// POST /reset-password, with the same rules and save.
type ResetUserPassword struct{}

// Reset validates and saves the new password.
func (ResetUserPassword) Reset(ctx context.Context, user *models.User, input map[string]any) error {
	return savePassword(ctx, user, input)
}

// savePassword checks the input's password with Keyring's rules for the
// user, with their name and address as words of their own, and saves its
// hash.
func savePassword(ctx context.Context, user *models.User, input map[string]any) error {
	k := keyring.From[models.User](ctx)
	rules, err := k.PasswordRules(ctx, user)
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

	// The password is protected: only Keyring's flows (a reset, a change
	// through PUT /user/password) may change it, and this fails anywhere
	// else, as the PHP package's check on saving the user model does.
	values := db.Values{"password": hashed, "updated_at": now(ctx)}
	if err := k.GuardChanges(ctx, user, values); err != nil {
		return err
	}
	_, err = db.Table("users").Where("id", "=", user.ID).Update(ctx, values)

	return err
}
