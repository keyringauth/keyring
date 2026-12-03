package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createUsersTable creates the users table of a new Laravel application,
// but that a user may have no password, as one who signed up with an
// identity provider has none. Keyring's own tables come with its package.
// Times are whole seconds, as PHP's timestamp() keeps them, so the table
// can be shared with a PHP application.
func createUsersTable(ctx context.Context) error {
	return schema.Create(ctx, "users", func(table *schema.Blueprint) {
		table.ID()
		table.String("name")
		table.String("email").Unique()
		table.Timestamp("email_verified_at").Precision(0).Nullable()
		table.String("password").Nullable()
		table.RememberToken()
		table.Timestamp("created_at").Precision(0).Nullable()
		table.Timestamp("updated_at").Precision(0).Nullable()
	})
}
