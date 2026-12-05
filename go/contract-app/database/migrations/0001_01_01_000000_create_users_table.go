package migrations

import (
	"context"

	"go.laravel.com/schema"
)

// createUsersTable creates the users table of a new Laravel application,
// which the PHP contract app has too, but that a user may have no
// password, as the PHP app's own migration allows.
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
