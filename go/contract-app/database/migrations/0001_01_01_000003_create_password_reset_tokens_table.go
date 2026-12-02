package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createPasswordResetTokensTable creates the password reset tokens of a new
// Laravel application, which the PHP contract app has too, and Keyring's
// password resets keep their links in.
func createPasswordResetTokensTable(ctx context.Context) error {
	return schema.Create(ctx, "password_reset_tokens", func(table *schema.Blueprint) {
		table.String("email").Primary()
		table.String("token")
		table.Timestamp("created_at").Precision(0).Nullable()
	})
}
