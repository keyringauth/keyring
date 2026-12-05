package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createPasswordResetTokensTableIfMissing creates Laravel's
// password_reset_tokens table, which Keyring's password resets keep their
// links in, unless the database has it already. A PHP application gets it
// from Laravel's first migration (0001_01_01_000000_create_users_table);
// a Laravel for Go application has none of its own, so without this a reset
// link couldn't be sent, nor a change finish forgetting the links. It's
// Laravel's schema, so a link either side sends works on the other.
//
// The PHP package has no such migration, so the name is one the PHP side's
// migrations table never has: on a database the PHP side migrated the
// table is there, and this does nothing.
func createPasswordResetTokensTableIfMissing(ctx context.Context) error {
	exists, err := schema.HasTable(ctx, "password_reset_tokens")
	if err != nil || exists {
		return err
	}

	return schema.Create(ctx, "password_reset_tokens", func(table *schema.Blueprint) {
		table.String("email").Primary()
		table.String("token")
		timestamp(table, "created_at").Nullable()
	})
}
